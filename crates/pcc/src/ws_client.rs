use crate::bridge::LocalBridge;
use crate::config::{
    arch_name, platform_name, save_creds, username, DeviceCreds, PKG_VERSION,
};
use crate::protocol::{
    encode_binary_response_frame, encode_response_frames, header_val, IncomingFrame,
    MAX_REASSEMBLED_BYTES,
};
use futures_util::{SinkExt, StreamExt};
use http::Request;
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::{client_async_tls_with_config, connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

pub struct RelayConfig {
    pub relay_url: String,
    pub session_id: String,
    pub device_name: String,
    pub readonly: bool,
    pub json_mode: bool,
}

struct ChunkAssembly {
    method: String,
    headers: HashMap<String, String>,
    chunks: Vec<String>,
    total_bytes: usize,
}

pub async fn pair_device(relay_url: &str, device_name: &str) -> Result<DeviceCreds, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let start_url = format!("{}/relay/pair/start", relay_url.trim_end_matches('/'));
    let mid = crate::config::machine_id();
    let resp = client
        .post(&start_url)
        .json(&json!({ "name": device_name, "machineId": mid }))
        .send()
        .await
        .map_err(|e| format!("Pairing request failed: {}", e))?;
    let val: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let pair_id = val["pairId"].as_str().ok_or("Missing pairId in response")?.to_string();
    let proof = val["proof"].as_str().ok_or("Missing proof in response")?.to_string();
    let code = val["code"].as_str().unwrap_or("?");
    let approval_url = val["approvalUrl"].as_str().unwrap_or(relay_url);

    eprintln!("\nNEW DEVICE: {}", device_name);
    eprintln!("PAIRING CODE: {}", code);
    eprintln!("Approve at: {}\nWaiting for approval...", approval_url);

    let poll_url = format!("{}/relay/pair/poll", relay_url.trim_end_matches('/'));
    for _ in 0..720 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let Ok(r) = client
            .post(&poll_url)
            .json(&json!({ "pairId": pair_id, "proof": proof }))
            .send()
            .await
        else {
            continue;
        };
        let status = r.status();
        let Ok(j) = r.json::<serde_json::Value>().await else { continue; };
        if status.as_u16() == 404 {
            return Err(j["error"].as_str().unwrap_or("Pairing expired").to_string());
        }
        if j["status"].as_str() == Some("approved") {
            let device_id = j["deviceId"].as_str().unwrap_or("").to_string();
            let token = j["token"].as_str().unwrap_or("").to_string();
            if !device_id.is_empty() && !token.is_empty() {
                let creds = DeviceCreds {
                    device_id,
                    token,
                    relay: Some(relay_url.to_string()),
                    name: Some(device_name.to_string()),
                };
                save_creds(&creds).map_err(|e| format!("Failed saving credentials: {}", e))?;
                eprintln!("✅ Device paired and saved!");
                return Ok(creds);
            }
        }
    }
    Err("Pairing timed out".into())
}

pub async fn run_relay_loop(
    creds: DeviceCreds,
    cfg: RelayConfig,
    bridge: Arc<LocalBridge>,
) -> Result<(), String> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_ctrlc = stop.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        stop_ctrlc.store(true, Ordering::SeqCst);
    });

    let mut backoff_ms = 1000u64;
    let mut attempt = 0u64;

    while !stop.load(Ordering::SeqCst) {
        attempt += 1;
        let trimmed = cfg.relay_url.trim().trim_end_matches('/');
        let ws_base = if trimmed.starts_with("https://") {
            trimmed.replacen("https://", "wss://", 1)
        } else if trimmed.starts_with("http://") {
            trimmed.replacen("http://", "ws://", 1)
        } else if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
            trimmed.to_string()
        } else {
            format!("ws://{}", trimmed)
        };
        let ws_url = format!("{}/relay/ws", ws_base);
        eprintln!("🌐 Connecting to relay (attempt #{})...", attempt);

        let req = Request::builder()
            .uri(&ws_url)
            .header("Host", extract_host(&ws_url))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", tokio_tungstenite::tungstenite::handshake::client::generate_key())
            .header("Authorization", format!("Bearer {}", creds.token))
            .header("X-Device-ID", &creds.device_id)
            .header("X-Device-Name", &cfg.device_name)
            .header("X-Session-ID", &cfg.session_id)
            .header("X-Device-Platform", platform_name())
            .header("X-Device-Arch", arch_name())
            .header("X-Device-Node", format!("rust-{}", PKG_VERSION))
            .header("X-Device-Version", PKG_VERSION)
            .header("X-Device-Machine-ID", crate::config::machine_id())
            .header("X-Device-Mode", if cfg.readonly { "READONLY" } else { "FULL" })
            .body(())
            .map_err(|e| e.to_string())?;

        let started = Instant::now();
        match connect_ws_with_proxy(req, &ws_url).await {
            Ok((ws_stream, _)) => {
                backoff_ms = 1000;
                let connected_at = Instant::now();
                let (mut ws_sink, mut ws_reader) = ws_stream.split();
                let (tx, mut rx) = mpsc::unbounded_channel::<Message>();

                let writer_task = tokio::spawn(async move {
                    while let Some(msg) = rx.recv().await {
                        if ws_sink.send(msg).await.is_err() {
                            break;
                        }
                    }
                });

                // Push tool manifest immediately
                let idx_stats = bridge.engine.index.stats();
                let mut manifest_frame = json!({
                    "kind": "manifest",
                    "tools": bridge.engine.manifest(),
                    "context": {
                        "username": username(),
                        "shell": std::env::var("SHELL").unwrap_or_else(|_| "sh".to_string()),
                        "cwd": bridge.engine.current_cwd().display().to_string(),
                        "homeDir": crate::config::home_dir().display().to_string(),
                        "nativeEngine": "pcc-rust-v2",
                        "ripgrep": true,
                        "indexTruncated": idx_stats.truncated,
                        "indexedFiles": idx_stats.files,
                        "indexedSymbols": idx_stats.symbols,
                    }
                });
                if let Some(ref kp) = bridge.e2ee {
                    manifest_frame["e2eePublicKey"] = json!(kp.public_key);
                }
                let _ = tx.send(Message::Text(manifest_frame.to_string().into()));

                eprintln!("✅ Pure-Rust PCC v{} connected in {}ms", PKG_VERSION, started.elapsed().as_millis());
                eprintln!(
                    "   Device: {}#{} | OS: {}/{} | Workspace: {} | Index: {} files, {} symbols",
                    cfg.device_name,
                    cfg.session_id,
                    platform_name(),
                    arch_name(),
                    bridge.engine.current_cwd().display(),
                    idx_stats.files,
                    idx_stats.symbols
                );
                if cfg.json_mode {
                    println!("{}", json!({ "event": "connected", "version": PKG_VERSION, "session": cfg.session_id }));
                } else {
                    println!("CONNECTED (Pure-Rust v{}). Ctrl+C to disconnect.", PKG_VERSION);
                }

                // Heartbeat task
                let hb_tx = tx.clone();
                let hb_stop = stop.clone();
                let hb_task = tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(25));
                    interval.tick().await;
                    while !hb_stop.load(Ordering::SeqCst) {
                        interval.tick().await;
                        if hb_tx.send(Message::Ping(Vec::new().into())).is_err() {
                            break;
                        }
                    }
                });

                let mut incoming_chunked: HashMap<String, ChunkAssembly> = HashMap::new();

                while !stop.load(Ordering::SeqCst) {
                    let next = tokio::select! {
                        msg = ws_reader.next() => msg,
                        _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
                    };
                    let Some(frame_res) = next else { break; };
                    let Ok(msg) = frame_res else { break; };

                    match msg {
                        Message::Text(txt) => {
                            if txt.as_str() == "pong" {
                                continue;
                            }
                            let Ok(frame) = serde_json::from_str::<IncomingFrame>(txt.as_str()) else {
                                continue;
                            };
                            match frame.kind.as_str() {
                                "ping" => {
                                    let pong = json!({
                                        "kind": "pong",
                                        "id": frame.id,
                                        "sessionId": cfg.session_id,
                                        "uptimeMs": connected_at.elapsed().as_millis() as u64,
                                        "gatewayReady": true,
                                        "turboReady": true,
                                        "mode": if cfg.readonly { "READONLY" } else { "FULL" },
                                        "version": PKG_VERSION,
                                    });
                                    let _ = tx.send(Message::Text(pong.to_string().into()));
                                }
                                "shutdown" => {
                                    eprintln!("🛑 Remote shutdown requested: {}", frame.reason.as_deref().unwrap_or("relay control"));
                                    stop.store(true, Ordering::SeqCst);
                                    let _ = tx.send(Message::Close(None));
                                    break;
                                }
                                "cancel" => {
                                    if let Some(id) = frame.id {
                                        incoming_chunked.remove(&id);
                                    }
                                }
                                "request" => {
                                    if let Some(id) = frame.id {
                                        let b = bridge.clone();
                                        let out_tx = tx.clone();
                                        let m = frame.method.unwrap_or_else(|| "POST".to_string());
                                        let h = frame.headers.unwrap_or_default();
                                        let body = frame.body.unwrap_or_default();
                                        tokio::spawn(async move {
                                            let accept_bin = header_val(&h, "x-pcc-accept-binary") == "1";
                                            let res = b.handle_rpc(&m, &h, &body).await;
                                            if accept_bin {
                                                if let Some(bin) = encode_binary_response_frame(&id, &res) {
                                                    let _ = out_tx.send(Message::Binary(bin.into()));
                                                    return;
                                                }
                                            }
                                            for encoded in encode_response_frames(&id, &res) {
                                                let _ = out_tx.send(Message::Text(encoded.into()));
                                            }
                                        });
                                    }
                                }
                                "request_start" => {
                                    if let Some(id) = frame.id {
                                        incoming_chunked.insert(
                                            id,
                                            ChunkAssembly {
                                                method: frame.method.unwrap_or_else(|| "POST".to_string()),
                                                headers: frame.headers.unwrap_or_default(),
                                                chunks: Vec::new(),
                                                total_bytes: 0,
                                            },
                                        );
                                    }
                                }
                                "request_chunk" => {
                                    if let Some(id) = frame.id {
                                        if let Some(entry) = incoming_chunked.get_mut(&id) {
                                            let piece = frame.data.unwrap_or_default();
                                            entry.total_bytes += piece.len();
                                            if entry.total_bytes > MAX_REASSEMBLED_BYTES {
                                                incoming_chunked.remove(&id);
                                            } else {
                                                entry.chunks.push(piece);
                                            }
                                        }
                                    }
                                }
                                "request_end" => {
                                    if let Some(id) = frame.id {
                                        if let Some(entry) = incoming_chunked.remove(&id) {
                                            let b = bridge.clone();
                                            let out_tx = tx.clone();
                                            let body = entry.chunks.concat();
                                            tokio::spawn(async move {
                                                let accept_bin = header_val(&entry.headers, "x-pcc-accept-binary") == "1";
                                                let res = b.handle_rpc(&entry.method, &entry.headers, &body).await;
                                                if accept_bin {
                                                    if let Some(bin) = encode_binary_response_frame(&id, &res) {
                                                        let _ = out_tx.send(Message::Binary(bin.into()));
                                                        return;
                                                    }
                                                }
                                                for encoded in encode_response_frames(&id, &res) {
                                                    let _ = out_tx.send(Message::Text(encoded.into()));
                                                }
                                            });
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        Message::Ping(p) => {
                            let _ = tx.send(Message::Pong(p));
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }

                hb_task.abort();
                drop(tx);
                let _ = writer_task.await;
            }
            Err(e) => {
                eprintln!("⚠️ Relay connection failed: {}", e);
            }
        }

        if stop.load(Ordering::SeqCst) {
            break;
        }
        eprintln!("🔄 Reconnecting in {}ms...", backoff_ms);
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        backoff_ms = (backoff_ms * 2).min(15000);
    }

    Ok(())
}

fn extract_host(ws_url: &str) -> String {
    ws_url
        .trim_start_matches("wss://")
        .trim_start_matches("ws://")
        .split('/')
        .next()
        .unwrap_or("localhost")
        .to_string()
}

fn resolve_proxy_addr(target_host: &str) -> Option<String> {
    let no_proxy = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    let host_only = target_host.split(':').next().unwrap_or(target_host).to_ascii_lowercase();
    for rule in no_proxy.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
        if rule == "*" || host_only == rule || (rule.starts_with('.') && host_only.ends_with(&rule)) {
            return None;
        }
    }
    let raw = std::env::var("HTTPS_PROXY")
        .or_else(|_| std::env::var("https_proxy"))
        .or_else(|_| std::env::var("ALL_PROXY"))
        .or_else(|_| std::env::var("all_proxy"))
        .or_else(|_| std::env::var("HTTP_PROXY"))
        .or_else(|_| std::env::var("http_proxy"))
        .ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let host_port = stripped.split('/').next().unwrap_or("").trim();
    if host_port.is_empty() { None } else { Some(host_port.to_string()) }
}

async fn connect_ws_with_proxy(
    req: Request<()>,
    ws_url: &str,
) -> Result<(WebSocketStream<MaybeTlsStream<TcpStream>>, tokio_tungstenite::tungstenite::handshake::client::Response), String> {
    let is_tls = ws_url.starts_with("wss://");
    let host_port = extract_host(ws_url);
    let target_addr = if host_port.contains(':') {
        host_port.clone()
    } else {
        format!("{}:{}", host_port, if is_tls { 443 } else { 80 })
    };

    if let Some(proxy_addr) = resolve_proxy_addr(&host_port) {
        eprintln!("🌐 Tunneling via HTTP proxy {} → {}", proxy_addr, target_addr);
        let mut stream = TcpStream::connect(&proxy_addr)
            .await
            .map_err(|e| format!("Proxy connect {} failed: {}", proxy_addr, e))?;
        let connect_req = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            target_addr, target_addr
        );
        stream
            .write_all(connect_req.as_bytes())
            .await
            .map_err(|e| format!("Proxy CONNECT write failed: {}", e))?;
        let mut buf = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") && buf.len() < 8192 {
            let n = stream.read(&mut byte).await.map_err(|e| format!("Proxy read failed: {}", e))?;
            if n == 0 {
                return Err("Proxy closed connection during CONNECT".into());
            }
            buf.push(byte[0]);
        }
        let header_str = String::from_utf8_lossy(&buf);
        let first_line = header_str.lines().next().unwrap_or("");
        if !first_line.contains(" 200") {
            return Err(format!("Proxy CONNECT rejected: {}", first_line));
        }
        return client_async_tls_with_config(req, stream, None, None)
            .await
            .map_err(|e| e.to_string());
    }

    connect_async(req).await.map_err(|e| e.to_string())
}
