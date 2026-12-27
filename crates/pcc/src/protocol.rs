use base64::{engine::general_purpose::STANDARD as B64, Engine};
use flate2::{write::GzEncoder, Compression};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;

pub const WS_CHUNK_SIZE: usize = 256 * 1024;
pub const GZIP_WIRE_THRESHOLD_BYTES: usize = 8192;
pub const MAX_REASSEMBLED_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingFrame {
    pub kind: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RpcResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
}

impl RpcResponse {
    pub fn json(status: u16, val: &Value) -> Self {
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        Self {
            status,
            headers,
            body: serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string()),
        }
    }

    pub fn compress_wire_if_accepted(mut self, incoming_headers: &HashMap<String, String>) -> Self {
        if self.body.len() < GZIP_WIRE_THRESHOLD_BYTES {
            return self;
        }
        let accepts_gzip = header_val(incoming_headers, "x-pcc-accept-encoding")
            .to_ascii_lowercase()
            .contains("gzip");
        if !accepts_gzip {
            return self;
        }
        let mut enc = GzEncoder::new(Vec::new(), Compression::new(6));
        if enc.write_all(self.body.as_bytes()).is_ok() {
            if let Ok(compressed) = enc.finish() {
                let gz_b64 = B64.encode(&compressed);
                if (gz_b64.len() as f64) < (self.body.len() as f64) * 0.85 {
                    self.headers.insert("x-pcc-encoding".to_string(), "gzip".to_string());
                    self.body = gz_b64;
                }
            }
        }
        self
    }
}

pub fn header_val<'a>(headers: &'a HashMap<String, String>, key: &str) -> &'a str {
    let lower = key.to_ascii_lowercase();
    for (k, v) in headers {
        if k.to_ascii_lowercase() == lower {
            return v.as_str();
        }
    }
    ""
}

pub fn encode_response_frames(id: &str, res: &RpcResponse) -> Vec<String> {
    if res.body.len() <= WS_CHUNK_SIZE {
        return vec![json!({
            "kind": "response",
            "id": id,
            "status": res.status,
            "headers": res.headers,
            "body": res.body,
        })
        .to_string()];
    }
    let mut frames = Vec::new();
    frames.push(
        json!({
            "kind": "response_start",
            "id": id,
            "status": res.status,
            "headers": res.headers,
            "stream": false,
        })
        .to_string(),
    );
    let bytes = res.body.as_bytes();
    let mut offset = 0usize;
    let mut seq = 0usize;
    while offset < bytes.len() {
        let mut end = (offset + WS_CHUNK_SIZE).min(bytes.len());
        while end > offset && !res.body.is_char_boundary(end) {
            end -= 1;
        }
        frames.push(
            json!({
                "kind": "response_chunk",
                "id": id,
                "seq": seq,
                "data": &res.body[offset..end],
            })
            .to_string(),
        );
        seq += 1;
        offset = end;
    }
    frames.push(
        json!({
            "kind": "response_end",
            "id": id,
            "totalSeq": seq,
        })
        .to_string(),
    );
    frames
}

pub fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

pub fn jsonrpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

pub fn mcp_text_result(text: String, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_gzip_shrinks_compressible_payload() {
        let big = "hello world repeated line for gzip test\n".repeat(1000);
        let mut req_h = HashMap::new();
        req_h.insert("x-pcc-accept-encoding".to_string(), "gzip".to_string());
        let res = RpcResponse {
            status: 200,
            headers: HashMap::new(),
            body: big.clone(),
        }
        .compress_wire_if_accepted(&req_h);
        assert_eq!(res.headers.get("x-pcc-encoding").map(|s| s.as_str()), Some("gzip"));
        assert!(res.body.len() < big.len() / 10);
    }
}
