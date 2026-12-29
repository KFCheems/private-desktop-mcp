use regex::RegexBuilder;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_ENTRIES: usize = 64;
const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024; // 32 MiB cap

#[derive(Clone)]
struct MemEntry {
    handle: String,
    label: String,
    content: String,
    sha256: String,
    lines: usize,
    created_at: u64,
}

pub struct MemPool {
    entries: HashMap<String, MemEntry>,
    order: VecDeque<String>,
    total_bytes: usize,
}

impl MemPool {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            total_bytes: 0,
        }
    }

    fn evict_if_needed(&mut self, incoming: usize) {
        while (self.entries.len() >= MAX_ENTRIES || self.total_bytes + incoming > MAX_TOTAL_BYTES)
            && !self.order.is_empty()
        {
            if let Some(old_key) = self.order.pop_front() {
                if let Some(removed) = self.entries.remove(&old_key) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.content.len());
                }
            }
        }
    }

    fn insert(&mut self, label: &str, content: String) -> MemEntry {
        let sha = format!("{:x}", Sha256::digest(content.as_bytes()));
        let handle = format!("@mem:{}", &sha[..8]);
        if let Some(existing) = self.entries.get(&handle) {
            return existing.clone();
        }
        let bytes = content.len();
        self.evict_if_needed(bytes);
        let lines = if content.is_empty() { 0 } else { content.lines().count() };
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = MemEntry {
            handle: handle.clone(),
            label: label.to_string(),
            content,
            sha256: sha,
            lines,
            created_at,
        };
        self.total_bytes += bytes;
        self.entries.insert(handle.clone(), entry.clone());
        self.order.push_back(handle);
        entry
    }
}

fn global_pool() -> &'static Mutex<MemPool> {
    static POOL: OnceLock<Mutex<MemPool>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(MemPool::new()))
}

pub fn format_summary(label: &str, handle: &str, content: &str, preview_lines: usize) -> String {
    let lines: Vec<&str> = content.lines().collect();
    let total = lines.len();
    let bytes = content.len();
    let mut out = format!(
        "[MEM HANDLE {} | label={} | {} lines, {} bytes]\n",
        handle, label, total, bytes
    );
    let head_n = (preview_lines / 2).max(4).min(total);
    let tail_n = (preview_lines - head_n).min(total.saturating_sub(head_n));
    for (i, line) in lines.iter().take(head_n).enumerate() {
        out.push_str(&format!("{}: {}\n", i + 1, line));
    }
    if total > head_n + tail_n {
        out.push_str(&format!(
            "... ({} lines omitted; use turbo_mem slice/grep on {}) ...\n",
            total - head_n - tail_n,
            handle
        ));
    }
    if tail_n > 0 {
        let start = total - tail_n;
        for (idx, line) in lines[start..].iter().enumerate() {
            out.push_str(&format!("{}: {}\n", start + idx + 1, line));
        }
    }
    out.trim_end_matches('\n').to_string()
}

pub fn put(label: &str, content: String) -> (String, String) {
    let entry = global_pool().lock().unwrap().insert(label, content);
    let summary = format_summary(&entry.label, &entry.handle, &entry.content, 16);
    (entry.handle, summary)
}

pub fn get_text(handle: &str) -> Option<String> {
    let key = normalize_handle(handle);
    global_pool()
        .lock()
        .unwrap()
        .entries
        .get(&key)
        .map(|e| e.content.clone())
}

pub fn grep_handle(handle: &str, pattern: &str, max_matches: usize) -> Result<String, String> {
    let text = get_text(handle).ok_or_else(|| format!("Unknown memory handle: {}", handle))?;
    let re = RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .map_err(|e| format!("Invalid regex: {}", e))?;
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if re.is_match(line) {
            hits.push(format!("{}: {}", idx + 1, line));
            if hits.len() >= max_matches {
                break;
            }
        }
    }
    Ok(format!(
        "[MEM GREP {} pattern=/{}/ -> {} match(es)]\n{}",
        normalize_handle(handle),
        pattern,
        hits.len(),
        hits.join("\n")
    ))
}

fn normalize_handle(h: &str) -> String {
    let t = h.trim();
    if t.starts_with("@mem:") {
        t.to_string()
    } else {
        format!("@mem:{}", t)
    }
}

pub fn turbo_mem(args: &Value) -> Result<String, String> {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("list");
    match action {
        "list" => {
            let pool = global_pool().lock().unwrap();
            let items: Vec<Value> = pool
                .order
                .iter()
                .filter_map(|k| pool.entries.get(k))
                .map(|e| {
                    json!({
                        "handle": e.handle,
                        "label": e.label,
                        "bytes": e.content.len(),
                        "lines": e.lines,
                        "sha256": &e.sha256[..16],
                        "createdAt": e.created_at,
                    })
                })
                .collect();
            Ok(json!({
                "count": items.len(),
                "totalBytes": pool.total_bytes,
                "maxBytes": MAX_TOTAL_BYTES,
                "handles": items,
            })
            .to_string())
        }
        "put" => {
            let text = args
                .get("text")
                .and_then(|v| v.as_str())
                .ok_or("text is required for put")?;
            let label = args.get("label").and_then(|v| v.as_str()).unwrap_or("manual");
            let (_h, summary) = put(label, text.to_string());
            Ok(summary)
        }
        "summary" => {
            let handle = args
                .get("handle")
                .and_then(|v| v.as_str())
                .ok_or("handle is required")?;
            let key = normalize_handle(handle);
            let pool = global_pool().lock().unwrap();
            let entry = pool
                .entries
                .get(&key)
                .ok_or_else(|| format!("Unknown memory handle: {}", key))?;
            Ok(format_summary(&entry.label, &entry.handle, &entry.content, 20))
        }
        "slice" => {
            let handle = args
                .get("handle")
                .and_then(|v| v.as_str())
                .ok_or("handle is required")?;
            let text = get_text(handle).ok_or_else(|| format!("Unknown memory handle: {}", handle))?;
            let lines: Vec<&str> = text.lines().collect();
            let total = lines.len();
            let start = args.get("start_line").and_then(|v| v.as_u64()).unwrap_or(1).max(1) as usize;
            let end = args
                .get("end_line")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .unwrap_or((start + 99).min(total))
                .min(total);
            let mut out = format!("=== {} ({}-{}/{}) ===\n", normalize_handle(handle), start, end, total);
            if start <= end && start <= total {
                for i in (start - 1)..end {
                    out.push_str(&format!("{}: {}\n", i + 1, lines[i]));
                }
            }
            Ok(out.trim_end_matches('\n').to_string())
        }
        "grep" => {
            let handle = args
                .get("handle")
                .and_then(|v| v.as_str())
                .ok_or("handle is required")?;
            let pattern = args
                .get("pattern")
                .and_then(|v| v.as_str())
                .ok_or("pattern is required")?;
            let max_matches = args.get("max_matches").and_then(|v| v.as_u64()).unwrap_or(60).clamp(1, 500) as usize;
            grep_handle(handle, pattern, max_matches)
        }
        "delete" => {
            let handle = args
                .get("handle")
                .and_then(|v| v.as_str())
                .ok_or("handle is required")?;
            let key = normalize_handle(handle);
            let mut pool = global_pool().lock().unwrap();
            let existed = if let Some(removed) = pool.entries.remove(&key) {
                pool.total_bytes = pool.total_bytes.saturating_sub(removed.content.len());
                pool.order.retain(|k| k != &key);
                true
            } else {
                false
            };
            Ok(json!({ "ok": true, "deleted": key, "existed": existed }).to_string())
        }
        "clear" => {
            let mut pool = global_pool().lock().unwrap();
            let count = pool.entries.len();
            pool.entries.clear();
            pool.order.clear();
            pool.total_bytes = 0;
            Ok(json!({ "ok": true, "cleared": count }).to_string())
        }
        _ => Err(format!("Unsupported turbo_mem action: {}", action)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_pool_put_grep_slice_works() {
        let mut big = String::new();
        for i in 1..=100 {
            big.push_str(&format!("line {} alpha_token_{}\n", i, i));
        }
        let (handle, summary) = put("unit-test", big);
        assert!(handle.starts_with("@mem:"));
        assert!(summary.contains("100 lines"));
        let g = grep_handle(&handle, "alpha_token_42", 10).unwrap();
        assert!(g.contains("42: line 42 alpha_token_42"));
        let s = turbo_mem(&json!({ "action": "slice", "handle": handle, "start_line": 10, "end_line": 12 })).unwrap();
        assert!(s.contains("10: line 10"));
        assert!(s.contains("12: line 12"));
    }
}
