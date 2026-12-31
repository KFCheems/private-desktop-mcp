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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::{
    client_async_tls_with_config, connect_async, tungstenite::Message, MaybeTlsStream,
    WebSocketStream,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(15);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
const LIVENESS_TIMEOUT_MS: u64 = 65_000;
const HEALTHY_RESET_DURATION: Duration = Duration::from_secs(10);
const CHUNK_TTL: Duration = Duration::from_secs(120);
const MAX_PENDING_CHUNKS: usize = 64;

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
    created_at: Instant,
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

fn spawn_shutdown_watcher(stop: Arc<AtomicBool>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        stop.store(true, Ordering::SeqCst);
    });
}

fn compute_jittered_backoff_ms(base_ms: u64, seed: u64) -> u64 {
    let clamped = base_ms.clamp(500, 15_000);
    // Deterministic ±25% jitter from seed without extra RNG overhead
    let mix = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    let pct = 75 + ((mix >> 32) % 51); // 75..=125
    ((clamped * pct) / 100).clamp(500, 15_000)
}

fn is_connection_stale(elapsed_ms: u64, last_rx_ms: u64, timeout_ms: u64) -> bool {
    elapsed_ms.saturating_sub(last_rx_ms) > timeout_ms
}

fn prune_stale_chunks(map: &mut HashMap<String, ChunkAssembly>, now: Instant, ttl: Duration) {
    map.retain(|_, v| now.saturating_duration_since(v.created_at) <= ttl);
}

pub async fn run_relay_loop(
    creds: DeviceCreds,
    cfg: RelayConfig,
    bridge: Arc<LocalBridge>,
) -> Result<(), String> {
    let stop = Arc::new(AtomicBool::new(false));
    spawn_shutdown_watcher(stop.clone());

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
        let connect_res = match tokio::time::timeout(
            CONNECT_TIMEOUT,
            connect_ws_with_proxy(req, &ws_url),
        )
        .await
        {
            Ok(r) => r,
            Err(_) => Err(format!("Connect timed out after {}s", CONNECT_TIMEOUT.as_secs())),
        };

        match connect_res {
            Ok((ws_stream, _)) => {
                let connected_at = Instant::now();
                let last_rx_ms = Arc::new(AtomicU64::new(0));
                let writer_dead = Arc::new(AtomicBool::new(false));
                let (mut ws_sink, mut ws_reader) = ws_stream.split();
                let (tx, mut rx) = mpsc::unbounded_channel::<Message>();

                let writer_dead_flag = writer_dead.clone();
                let writer_task = tokio::spawn(async move {
                    while let Some(msg) = rx.recv().await {
                        match tokio::time::timeout(WS_SEND_TIMEOUT, ws_sink.send(msg)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) | Err(_) => {
                                writer_dead_flag.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(2), ws_sink.close()).await;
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

                // Heartbeat task (WebSocket Ping every 20s)
                let hb_tx = tx.clone();
                let hb_stop = stop.clone();
                let hb_task = tokio::spawn(async move {
                    let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
                    interval.tick().await;
                    while !hb_stop.load(Ordering::SeqCst) {
                        interval.tick().await;
                        if hb_tx.send(Message::Ping(Vec::new().into())).is_err() {
                            break;
                        }
                    }
                });

                let mut incoming_chunked: HashMap<String, ChunkAssembly> = HashMap::new();
                let mut last_prune = Instant::now();

                while !stop.load(Ordering::SeqCst) {
                    if writer_dead.load(Ordering::Acquire) {
                        eprintln!("⚠️ WebSocket writer stalled or closed; reconnecting...");
                        break;
                    }
                    let elapsed_ms = connected_at.elapsed().as_millis() as u64;
                    if is_connection_stale(
                        elapsed_ms,
                        last_rx_ms.load(Ordering::Acquire),
                        LIVENESS_TIMEOUT_MS,
                    ) {
                        eprintln!(
                            "⚠️ Relay liveness timeout (>{}s without frame/pong); reconnecting...",
                            LIVENESS_TIMEOUT_MS / 1000
                        );
                        break;
                    }
                    if last_prune.elapsed() >= Duration::from_secs(30) {
                        prune_stale_chunks(&mut incoming_chunked, Instant::now(), CHUNK_TTL);
                        last_prune = Instant::now();
                    }

                    let next = tokio::select! {
                        msg = ws_reader.next() => msg,
                        _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
                    };
                    let Some(frame_res) = next else { break; };
                    let Ok(msg) = frame_res else { break; };

                    last_rx_ms.store(connected_at.elapsed().as_millis() as u64, Ordering::Release);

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
                                        let now = Instant::now();
                                        if incoming_chunked.len() >= MAX_PENDING_CHUNKS {
                                            prune_stale_chunks(&mut incoming_chunked, now, CHUNK_TTL);
                                        }
                                        if incoming_chunked.len() < MAX_PENDING_CHUNKS {
                                            incoming_chunked.insert(
                                                id,
                                                ChunkAssembly {
                                                    method: frame.method.unwrap_or_else(|| "POST".to_string()),
                                                    headers: frame.headers.unwrap_or_default(),
                                                    chunks: Vec::new(),
                                                    total_bytes: 0,
                                                    created_at: now,
                                                },
                                            );
                                        }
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
                        Message::Pong(_) => {}
                        Message::Close(_) => break,
                        _ => {}
                    }
                }

                if connected_at.elapsed() >= HEALTHY_RESET_DURATION {
                    backoff_ms = 1000;
                }

                hb_task.abort();
                if stop.load(Ordering::SeqCst) {
                    let _ = tx.send(Message::Close(None));
                }
                drop(tx);
                if tokio::time::timeout(Duration::from_secs(2), writer_task).await.is_err() {
                    // Writer was blocked on a half-open socket; do not stall reconnect/shutdown.
                }
            }
            Err(e) => {
                eprintln!("⚠️ Relay connection failed: {}", e);
            }
        }

        if stop.load(Ordering::SeqCst) {
            break;
        }
        let sleep_ms = compute_jittered_backoff_ms(backoff_ms, attempt ^ (std::process::id() as u64));
        eprintln!("🔄 Reconnecting in {}ms...", sleep_ms);
        tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
        backoff_ms = (backoff_ms * 2).min(15_000);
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
        let _ = stream.set_nodelay(true);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_jitter_stays_within_bounds_and_cap() {
        for seed in 0..32 {
            let ms = compute_jittered_backoff_ms(2000, seed);
            assert!((1500..=2500).contains(&ms), "got {}", ms);
            let capped = compute_jittered_backoff_ms(60_000, seed);
            assert!((11_250..=15_000).contains(&capped), "capped got {}", capped);
        }
    }

    #[test]
    fn liveness_detects_silent_half_open_socket() {
        assert!(!is_connection_stale(20_000, 15_000, LIVENESS_TIMEOUT_MS));
        assert!(!is_connection_stale(65_000, 0, LIVENESS_TIMEOUT_MS));
        assert!(is_connection_stale(65_001, 0, LIVENESS_TIMEOUT_MS));
        assert!(!is_connection_stale(120_000, 100_000, LIVENESS_TIMEOUT_MS));
        assert!(is_connection_stale(180_000, 100_000, LIVENESS_TIMEOUT_MS));
    }

    #[test]
    fn prune_stale_chunks_evicts_only_expired_entries() {
        let now = Instant::now();
        let mut map = HashMap::new();
        map.insert(
            "old".to_string(),
            ChunkAssembly {
                method: "POST".into(),
                headers: HashMap::new(),
                chunks: vec!["x".into()],
                total_bytes: 1,
                created_at: now - Duration::from_secs(180),
            },
        );
        map.insert(
            "fresh".to_string(),
            ChunkAssembly {
                method: "POST".into(),
                headers: HashMap::new(),
                chunks: vec!["y".into()],
                total_bytes: 1,
                created_at: now - Duration::from_secs(10),
            },
        );
        prune_stale_chunks(&mut map, now, CHUNK_TTL);
        assert!(!map.contains_key("old"));
        assert!(map.contains_key("fresh"));
    }
}
