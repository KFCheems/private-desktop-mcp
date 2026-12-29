use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const P2P_MAGIC: &[u8; 4] = b"P2P1";
const P2P_CHUNK_SIZE: usize = 256 * 1024;

/// Detect local Tailscale IPv4 (`100.64.0.0/10`) or fallback routable local IPv4.
pub fn detect_tailscale_ip() -> Option<String> {
    if let Ok(out) = Command::new("tailscale").args(["ip", "-4"]).output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            if let Some(ip) = s.lines().map(|l| l.trim()).find(|l| l.starts_with("100.")) {
                return Some(ip.to_string());
            }
        }
    }
    // Fast zero-exec UDP route probe toward Tailscale MagicDNS (100.100.100.100:53)
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("100.100.100.100:53").is_ok() {
            if let Ok(local) = sock.local_addr() {
                let ip = local.ip().to_string();
                if ip.starts_with("100.") {
                    return Some(ip);
                }
            }
        }
    }
    None
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err("key_hex must be 64 hex chars (32 bytes)".into());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid hex in key_hex".to_string())?;
    }
    Ok(out)
}

fn make_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(P2P_MAGIC);
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    n
}

/// Bind an ephemeral TCP listener and accept one AES-256-GCM encrypted P2P file stream.
pub async fn p2p_listen(
    target_path: PathBuf,
    key_hex: String,
    token: String,
    timeout_secs: u64,
    bind_override: Option<String>,
) -> Result<Value, String> {
    let key = decode_hex_32(&key_hex)?;
    let advertise_ip = bind_override
        .filter(|s| !s.is_empty())
        .or_else(detect_tailscale_ip)
        .ok_or("No Tailscale IPv4 detected on destination node for P2P direct transfer")?;

    let listener = TcpListener::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("P2P listener bind failed: {}", e))?;
    let port = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();

    let token_bytes = Sha256::digest(token.as_bytes());
    let dest = target_path.clone();
    let deadline = Duration::from_secs(timeout_secs.clamp(5, 180));

    tokio::spawn(async move {
        let Ok(Ok((mut stream, _peer))) = tokio::time::timeout(deadline, listener.accept()).await else {
            return;
        };
        let _ = handle_p2p_receive(&mut stream, &dest, &key, token_bytes.as_slice()).await;
    });

    Ok(json!({
        "ok": true,
        "ip": advertise_ip,
        "port": port,
        "addr": format!("{}:{}", advertise_ip, port),
        "path": target_path.display().to_string(),
        "timeoutSecs": deadline.as_secs(),
    }))
}

async fn handle_p2p_receive(
    stream: &mut TcpStream,
    dest: &Path,
    key: &[u8; 32],
    expected_token_hash: &[u8],
) -> Result<(), String> {
    let mut header = [0u8; 36];
    stream.read_exact(&mut header).await.map_err(|e| e.to_string())?;
    if &header[0..4] != P2P_MAGIC || &header[4..36] != expected_token_hash {
        let err_msg = json!({ "ok": false, "error": "P2P handshake auth failed" }).to_string();
        let _ = stream.write_all(err_msg.as_bytes()).await;
        return Err("P2P auth failed".into());
    }

    if let Some(parent) = dest.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let tmp_path = dest.with_extension(format!("p2p.{}.tmp", &uuid::Uuid::new_v4().to_string()[..8]));
    let mut out_file = tokio::fs::File::create(&tmp_path)
        .await
        .map_err(|e| format!("Create temp failed: {}", e))?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut total_bytes: u64 = 0;
    let mut seq: u64 = 0;

    loop {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.map_err(|e| e.to_string())?;
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if frame_len == 0 {
            break;
        }
        if frame_len > P2P_CHUNK_SIZE + 1024 {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err("P2P frame exceeds max size".into());
        }
        let mut ct = vec![0u8; frame_len];
        stream.read_exact(&mut ct).await.map_err(|e| e.to_string())?;
        let nonce_bytes = make_nonce(seq);
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ct.as_ref())
            .map_err(|_| "P2P AES-GCM decrypt failed".to_string())?;
        hasher.update(&pt);
        total_bytes += pt.len() as u64;
        out_file.write_all(&pt).await.map_err(|e| e.to_string())?;
        seq += 1;
    }

    out_file.flush().await.map_err(|e| e.to_string())?;
    drop(out_file);
    tokio::fs::rename(&tmp_path, dest)
        .await
        .map_err(|e| format!("Atomic rename failed: {}", e))?;

    let sha256 = format!("{:x}", hasher.finalize());
    let receipt = json!({ "ok": true, "bytes": total_bytes, "sha256": sha256 }).to_string();
    let _ = stream.write_all(receipt.as_bytes()).await;
    let _ = stream.shutdown().await;
    Ok(())
}

/// Stream a local file directly to a peer's P2P listener with AES-256-GCM encryption and SHA-256 verification.
pub async fn p2p_send(
    source_path: &Path,
    peer_addr: &str,
    key_hex: &str,
    token: &str,
    connect_timeout_secs: u64,
) -> Result<Value, String> {
    let key = decode_hex_32(key_hex)?;
    let t0 = Instant::now();

    let mut stream = tokio::time::timeout(
        Duration::from_secs(connect_timeout_secs.clamp(2, 30)),
        TcpStream::connect(peer_addr),
    )
    .await
    .map_err(|_| format!("P2P connect to {} timed out", peer_addr))?
    .map_err(|e| format!("P2P connect to {} failed: {}", peer_addr, e))?;

    let token_hash = Sha256::digest(token.as_bytes());
    let mut header = [0u8; 36];
    header[0..4].copy_from_slice(P2P_MAGIC);
    header[4..36].copy_from_slice(token_hash.as_slice());
    stream.write_all(&header).await.map_err(|e| e.to_string())?;

    let mut file = tokio::fs::File::open(source_path)
        .await
        .map_err(|e| format!("Open source failed: {}", e))?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; P2P_CHUNK_SIZE];
    let mut total_bytes: u64 = 0;
    let mut seq: u64 = 0;

    loop {
        let n = file.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_bytes += n as u64;
        let nonce_bytes = make_nonce(seq);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), &buf[..n])
            .map_err(|_| "P2P AES-GCM encrypt failed".to_string())?;
        let len_be = (ct.len() as u32).to_be_bytes();
        stream.write_all(&len_be).await.map_err(|e| e.to_string())?;
        stream.write_all(&ct).await.map_err(|e| e.to_string())?;
        seq += 1;
    }

    // EOF marker
    stream.write_all(&0u32.to_be_bytes()).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    // Read JSON receipt
    let mut receipt_buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(15), stream.read_to_end(&mut receipt_buf)).await;
    let receipt: Value = serde_json::from_slice(&receipt_buf)
        .map_err(|e| format!("Invalid P2P receipt: {}", e))?;
    if !receipt.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(receipt
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("P2P receiver reported failure")
            .to_string());
    }

    let local_sha = format!("{:x}", hasher.finalize());
    let remote_sha = receipt.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
    if !local_sha.eq_ignore_ascii_case(remote_sha) {
        return Err(format!("P2P SHA-256 mismatch: local={} remote={}", local_sha, remote_sha));
    }

    let elapsed_ms = t0.elapsed().as_millis().max(1) as u64;
    let mbps = ((total_bytes as f64 * 8.0) / (elapsed_ms as f64 / 1000.0)) / 1_000_000.0;

    Ok(json!({
        "ok": true,
        "mode": "p2p_direct",
        "peer": peer_addr,
        "bytes": total_bytes,
        "chunks": seq,
        "sha256": local_sha,
        "elapsedMs": elapsed_ms,
        "throughputMbps": (mbps * 100.0).round() / 100.0,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn p2p_direct_aes_gcm_streaming_roundtrip() {
        let dir = std::env::temp_dir().join(format!("pcc-p2p-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.bin");
        let dst = dir.join("dst.bin");
        let payload: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &payload).unwrap();

        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
        let token = "test-token-p2p".to_string();

        let info = p2p_listen(dst.clone(), key_hex.clone(), token.clone(), 15, Some("127.0.0.1".into()))
            .await
            .unwrap();
        let addr = info["addr"].as_str().unwrap();

        let res = p2p_send(&src, addr, &key_hex, &token, 5).await.unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["mode"], "p2p_direct");
        assert_eq!(res["bytes"].as_u64(), Some(payload.len() as u64));
        assert_eq!(std::fs::read(&dst).unwrap(), payload);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
