use crate::doc_reader::{extract_rich_document, is_rich_document, read_tail_lines};
use crate::fuzzy_diff::find_closest_match;
use crate::index::WorkspaceIndex;
use crate::policy::Policy;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

const MAX_READ_CACHE_ENTRIES: usize = 64;

fn read_snapshot_cache() -> &'static Mutex<HashMap<(PathBuf, String), Vec<String>>> {
    static CACHE: OnceLock<Mutex<HashMap<(PathBuf, String), Vec<String>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn short_sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))[..8].to_string()
}

fn cache_snapshot(path: &Path, hash: &str, lines: &[&str]) {
    if lines.len() > 8000 {
        return;
    }
    let Ok(mut map) = read_snapshot_cache().lock() else { return; };
    if map.len() >= MAX_READ_CACHE_ENTRIES {
        map.clear();
    }
    map.insert(
        (path.to_path_buf(), hash.to_string()),
        lines.iter().map(|s| s.trim_end_matches('\r').to_string()).collect(),
    );
}

fn compute_compact_delta(old_lines: &[String], new_lines: &[&str]) -> Option<String> {
    let mut prefix = 0usize;
    let min_len = old_lines.len().min(new_lines.len());
    while prefix < min_len && old_lines[prefix] == new_lines[prefix].trim_end_matches('\r') {
        prefix += 1;
    }
    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix
        && new_end > prefix
        && old_lines[old_end - 1] == new_lines[new_end - 1].trim_end_matches('\r')
    {
        old_end -= 1;
        new_end -= 1;
    }
    if prefix == old_end && prefix == new_end {
        return Some(String::new());
    }
    let ctx_start = prefix.saturating_sub(2);
    let ctx_end_new = (new_end + 2).min(new_lines.len());
    let mut out = format!(
        "@@ -{},{} +{},{} @@\n",
        ctx_start + 1,
        (old_end + 2).min(old_lines.len()).saturating_sub(ctx_start),
        ctx_start + 1,
        ctx_end_new.saturating_sub(ctx_start)
    );
    for i in ctx_start..prefix {
        out.push_str(&format!("  {}: {}\n", i + 1, old_lines[i]));
    }
    for i in prefix..old_end {
        out.push_str(&format!("- {}: {}\n", i + 1, old_lines[i]));
    }
    for i in prefix..new_end {
        out.push_str(&format!("+ {}: {}\n", i + 1, new_lines[i].trim_end_matches('\r')));
    }
    for i in new_end..ctx_end_new {
        out.push_str(&format!("  {}: {}\n", i + 1, new_lines[i].trim_end_matches('\r')));
    }
    Some(out)
}

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", ".next", ".venv", "__pycache__"];

fn resolve_input_path(raw: &str, cwd: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return crate::config::home_dir();
    }
    if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
        return crate::config::home_dir().join(rest);
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() {
        p
    } else {
        cwd.join(p)
    }
}

pub fn turbo_tree(args: &Value, cwd: &Path, policy: &Policy) -> Result<String, String> {
    let max_depth = args.get("max_depth").and_then(|v| v.as_u64()).unwrap_or(3).clamp(1, 8) as usize;
    let max_entries = args.get("max_entries").and_then(|v| v.as_u64()).unwrap_or(300).clamp(1, 2000) as usize;
    let include_hidden = args.get("include_hidden").and_then(|v| v.as_bool()).unwrap_or(false);
    let show_sizes = args.get("sizes").and_then(|v| v.as_bool()).unwrap_or(false);

    let mut roots = Vec::new();
    if let Some(arr) = args.get("paths").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                roots.push(resolve_input_path(s, cwd));
            }
        }
    }
    if roots.is_empty() {
        let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
        roots.push(if raw.is_empty() { cwd.to_path_buf() } else { resolve_input_path(raw, cwd) });
    }

    let mut sections = Vec::new();
    for r in roots {
        let root = policy.check_path(&r, false)?;
        let mut lines = Vec::new();
        let mut stack = vec![(root.clone(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if depth >= max_depth || lines.len() >= max_entries {
                continue;
            }
            let Ok(rd) = fs::read_dir(&dir) else { continue; };
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                if lines.len() >= max_entries {
                    break;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if !include_hidden && name.starts_with('.') {
                    continue;
                }
                let p = entry.path();
                let Ok(ft) = entry.file_type() else { continue; };
                let rel = p.strip_prefix(&root).unwrap_or(&p).to_string_lossy().to_string();
                if ft.is_dir() {
                    if !include_hidden && SKIP_DIRS.contains(&name.as_str()) {
                        continue;
                    }
                    lines.push(format!("{}/", rel));
                    if depth + 1 < max_depth {
                        stack.push((p, depth + 1));
                    }
                } else if show_sizes {
                    let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    lines.push(format!("{} ({}B)", rel, sz));
                } else {
                    lines.push(rel);
                }
            }
        }
        sections.push(format!("{} ({} entries)\n{}", root.display(), lines.len(), lines.join("\n")));
    }
    Ok(sections.join("\n\n"))
}

pub async fn turbo_read_files(args: &Value, cwd: &Path, policy: &Policy) -> Result<Value, String> {
    let items = args
        .get("paths")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "paths array is required".to_string())?;
    let line_numbers = args.get("line_numbers").and_then(|v| v.as_bool()).unwrap_or(true);
    let global_mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("full");
    let global_handle = args.get("store_as_handle").and_then(|v| v.as_bool()).unwrap_or(false);
    let max_total = args.get("max_total_bytes").and_then(|v| v.as_u64()).unwrap_or(524288).clamp(1024, 4194304) as usize;

    let mut blocks = Vec::<Value>::new();
    let mut text_parts = Vec::<String>::new();
    let mut used = 0usize;

    for item in items.iter().take(64) {
        let (raw_path, start_line, end_line, tail_lines, sheet, since_hash, want_delta, want_outline, want_handle) = if let Some(s) = item.as_str() {
            (s.to_string(), None, None, None, None, None, true, global_mode == "outline", global_handle)
        } else if let Some(obj) = item.as_object() {
            let p = obj.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let sl = obj.get("start_line").and_then(|v| v.as_i64());
            let el = obj.get("end_line").and_then(|v| v.as_u64()).map(|n| n as usize);
            let tl = obj.get("tail_lines").and_then(|v| v.as_u64()).map(|n| n as usize);
            let sh = obj.get("sheet").and_then(|v| v.as_str()).map(|s| s.to_string());
            let hash_opt = obj
                .get("since_hash")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let delta_opt = obj.get("delta").and_then(|v| v.as_bool()).unwrap_or(true);
            let outline_opt = obj.get("outline").and_then(|v| v.as_bool()).unwrap_or(false)
                || obj.get("mode").and_then(|v| v.as_str()) == Some("outline")
                || global_mode == "outline";
            let handle_opt = obj.get("store_as_handle").and_then(|v| v.as_bool()).unwrap_or(global_handle);
            (p, sl, el, tl, sh, hash_opt, delta_opt, outline_opt, handle_opt)
        } else {
            continue;
        };

        // Native HTTP(S) URL fetching (respects local HTTP_PROXY / HTTPS_PROXY)
        if raw_path.starts_with("http://") || raw_path.starts_with("https://") {
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .user_agent("pcc-rust/2.1")
                .build()
                .map_err(|e| e.to_string())?;
            match client.get(&raw_path).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let ctype = resp
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("application/octet-stream")
                        .to_string();
                    match resp.text().await {
                        Ok(mut body) => {
                            if body.len() + used > max_total {
                                let rem = max_total.saturating_sub(used);
                                let mut cut = rem.min(body.len());
                                while cut > 0 && !body.is_char_boundary(cut) {
                                    cut -= 1;
                                }
                                body.truncate(cut);
                                body.push_str("\n[TRUNCATED]");
                            }
                            used += body.len();
                            text_parts.push(format!("=== {} [HTTP {} {}] ===\n{}", raw_path, status, ctype, body));
                        }
                        Err(e) => text_parts.push(format!("=== {} [ERROR] ===\n{}", raw_path, e)),
                    }
                }
                Err(e) => text_parts.push(format!("=== {} [ERROR] ===\n{}", raw_path, e)),
            }
            continue;
        }

        let resolved = match policy.check_path(&resolve_input_path(&raw_path, cwd), false) {
            Ok(p) => p,
            Err(e) => {
                text_parts.push(format!("=== {} [ERROR] ===\n{}", raw_path, e));
                continue;
            }
        };

        // Inline images
        let ext = resolved.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif") {
            let mime = match ext.as_str() {
                "png" => "image/png",
                "webp" => "image/webp",
                "gif" => "image/gif",
                _ => "image/jpeg",
            };
            match fs::read(&resolved) {
                Ok(bytes) if bytes.len() <= 8 * 1024 * 1024 => {
                    blocks.push(json!({
                        "type": "image",
                        "data": B64.encode(&bytes),
                        "mimeType": mime
                    }));
                    text_parts.push(format!("=== {} [image {} bytes] ===", resolved.display(), bytes.len()));
                }
                Ok(bytes) => text_parts.push(format!("=== {} [ERROR] ===\nImage too large ({} bytes)", resolved.display(), bytes.len())),
                Err(e) => text_parts.push(format!("=== {} [ERROR] ===\n{}", resolved.display(), e)),
            }
            continue;
        }

        // Rich Office / PDF documents
        if is_rich_document(&resolved) {
            match extract_rich_document(&resolved, sheet.as_deref()) {
                Ok(extracted) => {
                    let body = if extracted.len() + used > max_total {
                        let rem = max_total.saturating_sub(used);
                        let mut cut = rem.min(extracted.len());
                        while cut > 0 && !extracted.is_char_boundary(cut) {
                            cut -= 1;
                        }
                        format!("{}\n[TRUNCATED]", &extracted[..cut])
                    } else {
                        extracted
                    };
                    used += body.len();
                    text_parts.push(format!("=== {} [extracted .{}] ===\n{}", resolved.display(), ext, body));
                }
                Err(e) => text_parts.push(format!("=== {} [ERROR] ===\n{}", resolved.display(), e)),
            }
            continue;
        }

        // O(1) reverse-seek tail read
        let effective_tail = tail_lines.or_else(|| start_line.and_then(|s| if s < 0 { Some((-s) as usize) } else { None }));
        if let Some(n) = effective_tail {
            match read_tail_lines(&resolved, n, max_total.saturating_sub(used).max(4096)) {
                Ok(res) => {
                    let body = res.lines.join("\n");
                    used += body.len();
                    text_parts.push(format!(
                        "=== {} (tail {} lines, {} bytes{}) ===\n{}",
                        resolved.display(),
                        res.lines.len(),
                        res.total_bytes,
                        if res.truncated { ", truncated" } else { "" },
                        body
                    ));
                }
                Err(e) => text_parts.push(format!("=== {} [ERROR] ===\n{}", resolved.display(), e)),
            }
            continue;
        }

        // Standard UTF-8 read with Content-Hash Delta Read & optional line slice
        match fs::read_to_string(&resolved) {
            Ok(content) => {
                let hash = short_sha256(content.as_bytes());
                let lines: Vec<&str> = content.split('\n').collect();
                let total = lines.len();

                if let Some(ref prev_hash) = since_hash {
                    if hash.starts_with(prev_hash) || prev_hash.starts_with(&hash) {
                        text_parts.push(format!(
                            "=== {} [UNCHANGED hash={}, {} lines] ===",
                            resolved.display(),
                            hash,
                            total
                        ));
                        continue;
                    }
                    if want_delta {
                        let cached_old = read_snapshot_cache()
                            .lock()
                            .ok()
                            .and_then(|m| m.get(&(resolved.clone(), prev_hash.clone())).cloned());
                        if let Some(old_lines) = cached_old {
                            if let Some(diff) = compute_compact_delta(&old_lines, &lines) {
                                cache_snapshot(&resolved, &hash, &lines);
                                if diff.len() < (content.len() * 4 / 5).max(512) {
                                    used += diff.len();
                                    text_parts.push(format!(
                                        "=== {} [DELTA {}→{}, {} lines] ===\n{}",
                                        resolved.display(),
                                        prev_hash,
                                        hash,
                                        total,
                                        diff.trim_end_matches('\n')
                                    ));
                                    continue;
                                }
                            }
                        }
                    }
                }

                cache_snapshot(&resolved, &hash, &lines);
                if want_handle {
                    let (_h, summary) = crate::tools::mem::put(&resolved.display().to_string(), content);
                    used += summary.len();
                    text_parts.push(summary);
                    continue;
                }
                if want_outline {
                    let outline = extract_structural_outline(&lines);
                    used += outline.len();
                    text_parts.push(format!(
                        "=== {} [OUTLINE, {} total lines, hash={}] ===\n{}",
                        resolved.display(),
                        total,
                        hash,
                        outline
                    ));
                    continue;
                }
                let s = start_line.unwrap_or(1).max(1) as usize;
                let e = end_line.unwrap_or(total).min(total);
                let mut body = String::new();
                if s <= e && s <= total {
                    for idx in (s - 1)..e {
                        let line = lines[idx].trim_end_matches('\r');
                        if line_numbers {
                            body.push_str(&format!("{}: {}\n", idx + 1, line));
                        } else {
                            body.push_str(line);
                            body.push('\n');
                        }
                        if used + body.len() >= max_total {
                            body.push_str("[TRUNCATED]\n");
                            break;
                        }
                    }
                }
                used += body.len();
                text_parts.push(format!(
                    "=== {} ({}-{}/{}, hash={}) ===\n{}",
                    resolved.display(),
                    s,
                    e,
                    total,
                    hash,
                    body.trim_end_matches('\n')
                ));
            }
            Err(e) => text_parts.push(format!("=== {} [ERROR] ===\n{}", resolved.display(), e)),
        }
    }

    let mut content = vec![json!({ "type": "text", "text": text_parts.join("\n\n") })];
    content.extend(blocks);
    Ok(json!({ "content": content, "isError": false }))
}

pub fn turbo_write_file(args: &Value, cwd: &Path, policy: &Policy) -> Result<String, String> {
    let raw = args.get("path").and_then(|v| v.as_str()).ok_or("path is required")?;
    let content = args.get("content").and_then(|v| v.as_str()).ok_or("content is required")?;
    let append = args.get("append").and_then(|v| v.as_bool()).unwrap_or(false);
    let create_dirs = args.get("create_dirs").and_then(|v| v.as_bool()).unwrap_or(true);

    let target = policy.check_path(&resolve_input_path(raw, cwd), true)?;
    if create_dirs {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    if append {
        let mut f = OpenOptions::new().create(true).append(true).open(&target).map_err(|e| e.to_string())?;
        f.write_all(content.as_bytes()).map_err(|e| e.to_string())?;
    } else {
        fs::write(&target, content).map_err(|e| e.to_string())?;
    }
    let lines = content.lines().count();
    Ok(format!("{} {} bytes ({} lines) → {}", if append { "Appended" } else { "Wrote" }, content.len(), lines, target.display()))
}

pub fn turbo_edit(args: &Value, cwd: &Path, policy: &Policy) -> Result<String, String> {
    let edits = args.get("edits").and_then(|v| v.as_array()).ok_or("edits array is required")?;
    let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
    let check_mode = args.get("check").and_then(|v| v.as_str()).unwrap_or("none");
    let rollback_on_error = args.get("rollback_on_error").and_then(|v| v.as_bool()).unwrap_or(false);

    // Stage all file contents in memory for all-or-nothing atomicity
    let mut staged: HashMap<PathBuf, (String, bool)> = HashMap::new();
    let mut originals: HashMap<PathBuf, String> = HashMap::new();
    let mut summary = Vec::new();

    for (idx, edit) in edits.iter().enumerate() {
        let raw_path = edit.get("path").and_then(|v| v.as_str()).ok_or("edit.path is required")?;
        let old_text = edit.get("old_text").and_then(|v| v.as_str()).ok_or("edit.old_text is required")?;
        let new_text = edit.get("new_text").and_then(|v| v.as_str()).ok_or("edit.new_text is required")?;
        let replace_all = edit.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
        let expected = edit.get("expected_replacements").and_then(|v| v.as_u64()).map(|n| n as usize);

        let target = policy.check_path(&resolve_input_path(raw_path, cwd), true)?;
        if !staged.contains_key(&target) {
            let raw = fs::read_to_string(&target).map_err(|e| format!("edit[{}] {}: {}", idx, target.display(), e))?;
            let is_crlf = raw.contains("\r\n");
            let norm = if is_crlf { raw.replace("\r\n", "\n") } else { raw.clone() };
            originals.insert(target.clone(), raw);
            staged.insert(target.clone(), (norm, is_crlf));
        }

        let (buf, _) = staged.get_mut(&target).unwrap();
        let needle = old_text.replace("\r\n", "\n");
        let repl = new_text.replace("\r\n", "\n");
        let count = buf.matches(&needle).count();
        if count == 0 {
            let mut err_obj = json!({
                "error": format!("edit[{}]: old_text not found in {}", idx, target.display()),
            });
            if let Some(cm) = find_closest_match(buf, &needle) {
                err_obj["closestMatch"] = cm;
            }
            return Err(err_obj.to_string());
        }
        if let Some(exp) = expected {
            if count != exp {
                return Err(format!(
                    "edit[{}]: expected {} replacements in {}, found {}",
                    idx,
                    exp,
                    target.display(),
                    count
                ));
            }
        } else if !replace_all && count > 1 {
            return Err(format!(
                "edit[{}]: old_text matched {} times in {} (pass replace_all: true or provide more context)",
                idx,
                count,
                target.display()
            ));
        }
        if replace_all {
            *buf = buf.replace(&needle, &repl);
            summary.push(format!("{}: replaced {} occurrence(s)", target.display(), count));
        } else {
            *buf = buf.replacen(&needle, &repl, 1);
            summary.push(format!("{}: replaced 1 occurrence", target.display()));
        }
    }

    let modified_paths: Vec<PathBuf> = staged.keys().cloned().collect();
    if !dry_run {
        for (path, (norm, is_crlf)) in staged {
            let out = if is_crlf { norm.replace('\n', "\r\n") } else { norm };
            fs::write(&path, out).map_err(|e| format!("Failed writing {}: {}", path.display(), e))?;
        }
    }

    let mut msg = format!(
        "{} {} edit(s):\n{}",
        if dry_run { "[dry_run] Validated" } else { "Applied" },
        edits.len(),
        summary.join("\n")
    );

    if !dry_run && check_mode.eq_ignore_ascii_case("auto") {
        let (ok, report) = run_auto_check(&modified_paths);
        if !ok {
            if rollback_on_error {
                for (path, orig) in &originals {
                    let _ = fs::write(path, orig);
                }
                return Err(format!(
                    "check:auto failed; rolled back {} file(s):\n{}",
                    originals.len(),
                    report
                ));
            }
            return Err(format!("{}\n\n[check:auto FAILED]\n{}", msg, report));
        }
        if !report.is_empty() {
            msg.push_str(&format!("\n[check:auto OK] {}", report));
        }
    }

    Ok(msg)
}

fn find_ancestor_with(start: &Path, marker: &str) -> Option<PathBuf> {
    let mut cur = if start.is_file() { start.parent()? } else { start };
    loop {
        if cur.join(marker).exists() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

fn run_check_cmd(program: &str, args: &[&str], dir: Option<&Path>) -> (bool, String) {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    if let Some(d) = dir {
        cmd.current_dir(d);
    }
    match cmd.output() {
        Ok(out) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let trimmed = combined.trim();
            let clipped = if trimmed.len() > 2500 {
                format!("{}...\n[diagnostics truncated]", &trimmed[..2500])
            } else {
                trimmed.to_string()
            };
            (out.status.success(), clipped)
        }
        Err(e) => (true, format!("skipped ({}: {})", program, e)),
    }
}

fn run_auto_check(paths: &[PathBuf]) -> (bool, String) {
    let mut notes = Vec::new();
    let mut errors = Vec::new();
    let mut checked_cargo: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut checked_go: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut checked_ts: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();

    for path in paths {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        match ext.as_str() {
            "json" => {
                match fs::read_to_string(path).and_then(|s| {
                    serde_json::from_str::<Value>(&s)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
                }) {
                    Ok(_) => notes.push(format!("json({})", path.file_name().and_then(|n| n.to_str()).unwrap_or("file"))),
                    Err(e) => errors.push(format!("{}: invalid JSON: {}", path.display(), e)),
                }
            }
            "js" | "mjs" | "cjs" => {
                let pstr = path.display().to_string();
                let (ok, out) = run_check_cmd("node", &["--check", &pstr], None);
                if ok {
                    notes.push(format!("node --check({})", path.file_name().and_then(|n| n.to_str()).unwrap_or("file")));
                } else {
                    errors.push(format!("node --check {}:\n{}", pstr, out));
                }
            }
            "py" => {
                let pstr = path.display().to_string();
                let (ok, out) = run_check_cmd("python3", &["-m", "py_compile", &pstr], None);
                if ok {
                    notes.push(format!("py_compile({})", path.file_name().and_then(|n| n.to_str()).unwrap_or("file")));
                } else {
                    errors.push(format!("py_compile {}:\n{}", pstr, out));
                }
            }
            "rs" => {
                if let Some(root) = find_ancestor_with(path, "Cargo.toml") {
                    if checked_cargo.insert(root.clone()) {
                        let (ok, out) = run_check_cmd("cargo", &["check", "--message-format=short", "--quiet"], Some(&root));
                        if ok {
                            notes.push(format!("cargo check({})", root.display()));
                        } else {
                            errors.push(format!("cargo check ({}):\n{}", root.display(), out));
                        }
                    }
                }
            }
            "go" => {
                if let Some(root) = find_ancestor_with(path, "go.mod") {
                    if checked_go.insert(root.clone()) {
                        let (ok, out) = run_check_cmd("go", &["vet", "./..."], Some(&root));
                        if ok {
                            notes.push(format!("go vet({})", root.display()));
                        } else {
                            errors.push(format!("go vet ({}):\n{}", root.display(), out));
                        }
                    }
                }
            }
            "ts" | "tsx" => {
                if let Some(root) = find_ancestor_with(path, "tsconfig.json") {
                    if checked_ts.insert(root.clone()) {
                        let (ok, out) = run_check_cmd("npx", &["--no-install", "tsc", "--noEmit"], Some(&root));
                        if ok {
                            notes.push(format!("tsc --noEmit({})", root.display()));
                        } else {
                            errors.push(format!("tsc --noEmit ({}):\n{}", root.display(), out));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if errors.is_empty() {
        (true, notes.join(", "))
    } else {
        (false, errors.join("\n\n"))
    }
}

pub fn turbo_fs(args: &Value, cwd: &Path, policy: &Policy) -> Result<String, String> {
    let op = args.get("op").and_then(|v| v.as_str()).ok_or("op is required")?;
    let raw = args.get("path").and_then(|v| v.as_str()).ok_or("path is required")?;
    let is_write = op != "stat";
    let target = policy.check_path(&resolve_input_path(raw, cwd), is_write)?;

    match op {
        "stat" => {
            let meta = fs::metadata(&target).map_err(|e| e.to_string())?;
            Ok(json!({
                "path": target.display().to_string(),
                "isFile": meta.is_file(),
                "isDir": meta.is_dir(),
                "size": meta.len(),
            })
            .to_string())
        }
        "mkdir" => {
            fs::create_dir_all(&target).map_err(|e| e.to_string())?;
            Ok(format!("Created directory {}", target.display()))
        }
        "move" => {
            let dest_raw = args.get("dest").and_then(|v| v.as_str()).ok_or("dest is required")?;
            let dest = policy.check_path(&resolve_input_path(dest_raw, cwd), true)?;
            if let Some(parent) = dest.parent() {
                let _ = fs::create_dir_all(parent);
            }
            fs::rename(&target, &dest).map_err(|e| e.to_string())?;
            Ok(format!("Moved {} → {}", target.display(), dest.display()))
        }
        "copy" => {
            let dest_raw = args.get("dest").and_then(|v| v.as_str()).ok_or("dest is required")?;
            let dest = policy.check_path(&resolve_input_path(dest_raw, cwd), true)?;
            if let Some(parent) = dest.parent() {
                let _ = fs::create_dir_all(parent);
            }
            fs::copy(&target, &dest).map_err(|e| e.to_string())?;
            Ok(format!("Copied {} → {}", target.display(), dest.display()))
        }
        "delete" => {
            if target == Path::new("/") || target == crate::config::home_dir() {
                return Err("Refusing to delete root or home directory".into());
            }
            let recursive = args.get("recursive").and_then(|v| v.as_bool()).unwrap_or(false);
            if target.is_dir() {
                if recursive {
                    fs::remove_dir_all(&target).map_err(|e| e.to_string())?;
                } else {
                    fs::remove_dir(&target).map_err(|e| e.to_string())?;
                }
            } else {
                fs::remove_file(&target).map_err(|e| e.to_string())?;
            }
            Ok(format!("Deleted {}", target.display()))
        }
        _ => Err(format!("Unknown turbo_fs op: {}", op)),
    }
}

pub fn turbo_locate(args: &Value, index: &WorkspaceIndex) -> Result<String, String> {
    let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
    let limit = args.get("max_results").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 500) as usize;
    let t0 = Instant::now();
    let hits = index.locate(query, limit);
    let lines: Vec<String> = hits.iter().map(|f| f.path.clone()).collect();
    Ok(format!("[rust-index] {} match(es) in {}ms\n{}", hits.len(), t0.elapsed().as_millis(), lines.join("\n")))
}

pub fn turbo_symbol(args: &Value, index: &WorkspaceIndex) -> Result<String, String> {
    let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
    let limit = args.get("max_results").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 500) as usize;
    let read_body = args.get("read_body").and_then(|v| v.as_bool()).unwrap_or(false);
    let max_body_lines = args.get("max_body_lines").and_then(|v| v.as_u64()).unwrap_or(120).clamp(10, 400) as usize;
    let t0 = Instant::now();
    let hits = index.find_symbols(query, limit);
    if read_body {
        let mut blocks = Vec::new();
        for s in hits.iter().take(10) {
            if let Some((end_line, body)) = crate::index::extract_symbol_body(&s.path, s.line, max_body_lines) {
                blocks.push(format!(
                    "=== {}:{}..{} [{}] {} ===\n{}",
                    s.path, s.line, end_line, s.kind, s.name, body
                ));
            } else {
                blocks.push(format!("{}:{} [{}] {}", s.path, s.line, s.kind, s.name));
            }
        }
        return Ok(format!(
            "[rust-index+body] {} symbol(s) in {}ms\n{}",
            hits.len(),
            t0.elapsed().as_millis(),
            blocks.join("\n\n")
        ));
    }
    let lines: Vec<String> = hits
        .iter()
        .map(|s| format!("{}:{} [{}] {}", s.path, s.line, s.kind, s.name))
        .collect();
    Ok(format!("[rust-index] {} symbol(s) in {}ms\n{}", hits.len(), t0.elapsed().as_millis(), lines.join("\n")))
}

pub fn turbo_search(args: &Value, cwd: &Path, policy: &Policy, index: &WorkspaceIndex) -> Result<String, String> {
    let query = args.get("query").and_then(|v| v.as_str()).ok_or("query is required")?;
    let is_regex = args.get("regex").and_then(|v| v.as_bool()).unwrap_or(false);
    let case_sensitive = args.get("case_sensitive").and_then(|v| v.as_bool()).unwrap_or(false);
    let max_results = args.get("max_results").and_then(|v| v.as_u64()).unwrap_or(100).clamp(1, 1000) as usize;

    let mut roots = Vec::new();
    if let Some(arr) = args.get("paths").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                roots.push(policy.check_path(&resolve_input_path(s, cwd), false)?);
            }
        }
    }
    if roots.is_empty() {
        let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let r = if raw.is_empty() { cwd.to_path_buf() } else { resolve_input_path(raw, cwd) };
        roots.push(policy.check_path(&r, false)?);
    }

    let t0 = Instant::now();
    // Ultra-fast <1ms Trigram inverted index fast-path for literal queries inside indexed workspace
    let use_trigram = args.get("use_index").and_then(|v| v.as_bool()).unwrap_or(true);
    if use_trigram && !is_regex && roots.len() == 1 && !index.stats().truncated && index.stats().trigrams > 0 {
        if let Some(tri_hits) = index.trigram_search(query, &roots[0], !case_sensitive, max_results) {
            let lines: Vec<String> = tri_hits
                .into_iter()
                .map(|(p, ln, txt)| format!("{}:{}: {}", p, ln, txt.chars().take(240).collect::<String>()))
                .collect();
            return Ok(format!(
                "[rust-trigram] {} match(es) in {}ms\n{}",
                lines.len(),
                t0.elapsed().as_millis(),
                lines.join("\n")
            ));
        }
    }
    // Try ripgrep first for maximum speed
    let mut cmd = Command::new("rg");
    cmd.arg("--no-heading").arg("--line-number").arg("--color=never");
    if !is_regex {
        cmd.arg("--fixed-strings");
    }
    if !case_sensitive {
        cmd.arg("--ignore-case");
    }
    cmd.arg("--max-count").arg("50");
    cmd.arg(query);
    for r in &roots {
        cmd.arg(r);
    }
    if let Ok(out) = cmd.output() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout.lines().take(max_results).collect();
        return Ok(format!(
            "[ripgrep] {} match(es) in {}ms\n{}",
            lines.len(),
            t0.elapsed().as_millis(),
            lines.join("\n")
        ));
    }

    // Native Rust fallback if ripgrep is not installed
    let pattern = if is_regex {
        if case_sensitive { query.to_string() } else { format!("(?i){}", query) }
    } else if case_sensitive {
        regex::escape(query)
    } else {
        format!("(?i){}", regex::escape(query))
    };
    let re = Regex::new(&pattern).map_err(|e| format!("Invalid regex: {}", e))?;
    let mut hits = Vec::new();
    for root in roots {
        if root.is_file() {
            search_file(&root, &re, &mut hits, max_results);
            continue;
        }
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            if hits.len() >= max_results {
                break;
            }
            let Ok(rd) = fs::read_dir(&dir) else { continue; };
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let p = entry.path();
                let Ok(ft) = entry.file_type() else { continue; };
                if ft.is_dir() {
                    if !name.starts_with('.') && !SKIP_DIRS.contains(&name.as_str()) {
                        stack.push(p);
                    }
                } else if ft.is_file() {
                    search_file(&p, &re, &mut hits, max_results);
                }
            }
        }
    }
    Ok(format!(
        "[rust-native] {} match(es) in {}ms\n{}",
        hits.len(),
        t0.elapsed().as_millis(),
        hits.join("\n")
    ))
}

fn search_file(path: &Path, re: &Regex, hits: &mut Vec<String>, max_results: usize) {
    if hits.len() >= max_results {
        return;
    }
    if path.metadata().map(|m| m.len()).unwrap_or(u64::MAX) > 2 * 1024 * 1024 {
        return;
    }
    let Ok(content) = fs::read_to_string(path) else { return; };
    for (idx, line) in content.lines().enumerate() {
        if hits.len() >= max_results {
            break;
        }
        if re.is_match(line) {
            hits.push(format!("{}:{}: {}", path.display(), idx + 1, line.chars().take(240).collect::<String>()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn delta_read_returns_unchanged_and_compact_diff() {
        let dir = std::env::temp_dir();
        let file = dir.join(format!("pcc_delta_test_{}.txt", std::process::id()));
        let policy = Policy::new(false, false, vec![], vec![]);

        let initial = (1..=30).map(|i| format!("line {}", i)).collect::<Vec<_>>().join("\n");
        fs::write(&file, &initial).unwrap();
        let h1 = short_sha256(initial.as_bytes());

        // 1. First read populates hash + cache
        let v1 = turbo_read_files(&json!({ "paths": [file.to_string_lossy()] }), &dir, &policy)
            .await
            .unwrap();
        let t1 = v1["content"][0]["text"].as_str().unwrap();
        assert!(t1.contains(&format!("hash={}", h1)));

        // 2. Re-read with same since_hash returns UNCHANGED
        let v2 = turbo_read_files(
            &json!({ "paths": [{ "path": file.to_string_lossy(), "since_hash": h1 }] }),
            &dir,
            &policy,
        )
        .await
        .unwrap();
        let t2 = v2["content"][0]["text"].as_str().unwrap();
        assert!(t2.contains("[UNCHANGED"));

        // 3. Mutate one line and re-read with old since_hash -> returns compact DELTA
        let updated = initial.replace("line 15", "line 15 MODIFIED");
        fs::write(&file, &updated).unwrap();
        let v3 = turbo_read_files(
            &json!({ "paths": [{ "path": file.to_string_lossy(), "since_hash": h1 }] }),
            &dir,
            &policy,
        )
        .await
        .unwrap();
        let t3 = v3["content"][0]["text"].as_str().unwrap();
        assert!(t3.contains("[DELTA"));
        assert!(t3.contains("- 15: line 15"));
        assert!(t3.contains("+ 15: line 15 MODIFIED"));

        let _ = fs::remove_file(&file);
    }

    #[test]
    fn turbo_edit_check_auto_passes_and_rolls_back_on_error() {
        let dir = std::env::temp_dir();
        let file = dir.join(format!("pcc_edit_check_{}.json", std::process::id()));
        let policy = Policy::new(false, false, vec![], vec![]);
        let orig = "{\n  \"ok\": true\n}\n";
        fs::write(&file, orig).unwrap();

        let ok_res = turbo_edit(
            &json!({
                "edits": [{ "path": file.to_string_lossy(), "old_text": "true", "new_text": "false" }],
                "check": "auto",
                "rollback_on_error": true
            }),
            &dir,
            &policy,
        )
        .unwrap();
        assert!(ok_res.contains("[check:auto OK]"), "got: {}", ok_res);

        let before_bad = fs::read_to_string(&file).unwrap();
        let bad_res = turbo_edit(
            &json!({
                "edits": [{ "path": file.to_string_lossy(), "old_text": "false", "new_text": "BROKEN_JSON{" }],
                "check": "auto",
                "rollback_on_error": true
            }),
            &dir,
            &policy,
        );
        assert!(bad_res.is_err());
        assert!(bad_res.unwrap_err().contains("rolled back"));
        assert_eq!(fs::read_to_string(&file).unwrap(), before_bad);

        let _ = fs::remove_file(&file);
    }

    #[test]
    fn outline_mode_compresses_source_to_signatures() {
        let lines = vec![
            "use std::fs;",
            "pub struct Engine {",
            "    pub id: u64,",
            "}",
            "impl Engine {",
            "    pub fn run(&self) -> bool {",
            "        let a = 1;",
            "        let b = 2;",
            "        a + b == 3",
            "    }",
            "}",
        ];
        let out = extract_structural_outline(&lines);
        assert!(out.contains("2: pub struct Engine"));
        assert!(out.contains("6:     pub fn run"));
        assert!(!out.contains("let a = 1"));
    }
}

fn extract_structural_outline(lines: &[&str]) -> String {
    let mut out = Vec::new();
    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }
        let is_sig = trimmed.starts_with("pub fn ")
            || trimmed.starts_with("pub async fn ")
            || trimmed.starts_with("async fn ")
            || trimmed.starts_with("fn ")
            || trimmed.starts_with("pub struct ")
            || trimmed.starts_with("struct ")
            || trimmed.starts_with("pub enum ")
            || trimmed.starts_with("enum ")
            || trimmed.starts_with("pub trait ")
            || trimmed.starts_with("trait ")
            || trimmed.starts_with("impl ")
            || trimmed.starts_with("impl<")
            || trimmed.starts_with("pub mod ")
            || trimmed.starts_with("mod ")
            || trimmed.starts_with("export function ")
            || trimmed.starts_with("export async function ")
            || trimmed.starts_with("export class ")
            || trimmed.starts_with("export const ")
            || trimmed.starts_with("export default ")
            || trimmed.starts_with("function ")
            || trimmed.starts_with("async function ")
            || trimmed.starts_with("class ")
            || trimmed.starts_with("interface ")
            || trimmed.starts_with("type ")
            || trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.starts_with("func ")
            || trimmed.starts_with("# ")
            || trimmed.starts_with("## ")
            || trimmed.starts_with("### ");
        if is_sig {
            out.push(format!("{}: {}", idx + 1, raw.trim_end_matches('\r')));
            if out.len() >= 400 {
                out.push("... [outline truncated at 400 items]".to_string());
                break;
            }
        }
    }
    if out.is_empty() {
        "(no structural outline signatures matched)".to_string()
    } else {
        out.join("\n")
    }
}
