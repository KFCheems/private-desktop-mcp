use crate::config::PKG_VERSION;
use crate::index::WorkspaceIndex;
use crate::policy::{normalize_path, Policy};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::RwLock;

pub fn turbo_clipboard(args: &Value) -> Result<String, String> {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("read");
    match action {
        "read" => read_clipboard(),
        "write" => {
            let text = args
                .get("text")
                .and_then(|v| v.as_str())
                .ok_or("text is required for clipboard write")?;
            write_clipboard(text)?;
            Ok(json!({ "ok": true, "action": "write", "bytes": text.len() }).to_string())
        }
        "clear" => {
            write_clipboard("")?;
            Ok(json!({ "ok": true, "action": "clear" }).to_string())
        }
        _ => Err(format!("Unsupported clipboard action: {}", action)),
    }
}

fn read_clipboard() -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("pbpaste").output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).to_string());
        }
        return Ok(String::from_utf8_lossy(&out.stdout).to_string());
    }
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", "Get-Clipboard -Raw"])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).to_string());
        }
        return Ok(String::from_utf8_lossy(&out.stdout).to_string());
    }
    #[cfg(target_os = "linux")]
    {
        let cmds: &[(&str, &[&str])] = &[
            ("wl-paste", &["--no-newline"]),
            ("xclip", &["-selection", "clipboard", "-o"]),
            ("xsel", &["--clipboard", "--output"]),
        ];
        for (bin, cargs) in cmds {
            if let Ok(out) = Command::new(bin).args(*cargs).output() {
                if out.status.success() {
                    return Ok(String::from_utf8_lossy(&out.stdout).to_string());
                }
            }
        }
        Err("Clipboard read failed (install wl-clipboard, xclip, or xsel)".to_string())
    }
}

fn write_clipboard(text: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        }
        let st = child.wait().map_err(|e| e.to_string())?;
        return if st.success() { Ok(()) } else { Err("pbcopy failed".into()) };
    }
    #[cfg(target_os = "windows")]
    {
        let mut child = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; $in = [Console]::In.ReadToEnd(); Set-Clipboard -Value $in",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        }
        let st = child.wait().map_err(|e| e.to_string())?;
        return if st.success() { Ok(()) } else { Err("Set-Clipboard failed".into()) };
    }
    #[cfg(target_os = "linux")]
    {
        let cmds: &[(&str, &[&str])] = &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ];
        for (bin, cargs) in cmds {
            if let Ok(mut child) = Command::new(bin).args(*cargs).stdin(Stdio::piped()).spawn() {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                if child.wait().map(|s| s.success()).unwrap_or(false) {
                    return Ok(());
                }
            }
        }
        Err("Clipboard write failed (install wl-clipboard, xclip, or xsel)".to_string())
    }
}

pub fn turbo_config(
    args: &Value,
    cwd_lock: &RwLock<PathBuf>,
    policy_lock: &RwLock<Policy>,
    index: &WorkspaceIndex,
) -> Result<String, String> {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("get");
    match action {
        "get" => {
            let p = policy_lock.read().unwrap().clone();
            let cwd = cwd_lock.read().unwrap().clone();
            let st = index.stats();
            Ok(json!({
                "version": PKG_VERSION,
                "engine": "pcc-rust-v2",
                "cwd": cwd.display().to_string(),
                "readonly": p.readonly,
                "dlp": p.dlp,
                "allowDirs": p.allow_dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>(),
                "indexedFiles": st.files,
                "indexedSymbols": st.symbols,
                "indexTruncated": st.truncated,
                "httpProxy": std::env::var("HTTP_PROXY").or_else(|_| std::env::var("http_proxy")).ok(),
                "httpsProxy": std::env::var("HTTPS_PROXY").or_else(|_| std::env::var("https_proxy")).ok()
            })
            .to_string())
        }
        "set" => {
            let mut changed = Vec::new();
            {
                let mut p = policy_lock.write().unwrap();
                if let Some(ro) = args.get("readonly").and_then(|v| v.as_bool()) {
                    if p.readonly && !ro {
                        return Err("Security policy: cannot disable readonly lock remotely once enabled".into());
                    }
                    p.readonly = ro;
                    changed.push("readonly");
                }
                if let Some(dlp) = args.get("dlp").and_then(|v| v.as_bool()) {
                    p.dlp = dlp;
                    changed.push("dlp");
                }
                if let Some(add_dir) = args.get("add_allow_dir").and_then(|v| v.as_str()) {
                    if p.readonly {
                        return Err("Cannot modify allow_dirs in READONLY mode".into());
                    }
                    let norm = normalize_path(PathBuf::from(add_dir));
                    if !p.allow_dirs.contains(&norm) {
                        p.allow_dirs.push(norm);
                    }
                    changed.push("add_allow_dir");
                }
            }
            if let Some(new_cwd) = args.get("cwd").and_then(|v| v.as_str()) {
                let p = policy_lock.read().unwrap().clone();
                let norm = p.check_path(Path::new(new_cwd), false)?;
                if !norm.is_dir() {
                    return Err(format!("Not a directory: {}", norm.display()));
                }
                *cwd_lock.write().unwrap() = norm;
                changed.push("cwd");
            }
            Ok(json!({ "ok": true, "changed": changed }).to_string())
        }
        _ => Err(format!("Unsupported turbo_config action: {}", action)),
    }
}

pub fn turbo_patch_data(args: &Value, cwd: &Path, policy: &Policy) -> Result<String, String> {
    let raw_path = args.get("path").and_then(|v| v.as_str()).ok_or("path is required")?;
    let p = {
        let pb = PathBuf::from(raw_path);
        if pb.is_absolute() { pb } else { cwd.join(pb) }
    };
    let target = policy.check_path(&p, true)?;
    let ops = args
        .get("ops")
        .and_then(|v| v.as_array())
        .ok_or("ops array is required")?;
    let format = args.get("format").and_then(|v| v.as_str()).unwrap_or("auto");
    let ext = target
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let eff_fmt = if format == "auto" {
        match ext.as_str() {
            "json" => "json",
            "env" | "ini" | "conf" => "env",
            "toml" => "toml",
            _ => "json",
        }
    } else {
        format
    };

    match eff_fmt {
        "json" => {
            let content = if target.exists() {
                fs::read_to_string(&target).map_err(|e| e.to_string())?
            } else {
                "{}".to_string()
            };
            let mut root: Value =
                serde_json::from_str(&content).map_err(|e| format!("Invalid JSON: {}", e))?;
            let mut applied = 0usize;
            for op in ops {
                let kind = op.get("op").and_then(|v| v.as_str()).unwrap_or("set");
                let key = op.get("key").and_then(|v| v.as_str()).ok_or("op.key is required")?;
                let segs: Vec<&str> = key.split('.').filter(|s| !s.is_empty()).collect();
                if segs.is_empty() {
                    return Err("op.key cannot be empty".into());
                }
                match kind {
                    "set" => {
                        let val = op.get("value").cloned().unwrap_or(Value::Null);
                        json_set_path(&mut root, &segs, val)?;
                        applied += 1;
                    }
                    "delete" => {
                        if json_delete_path(&mut root, &segs) {
                            applied += 1;
                        }
                    }
                    "merge" => {
                        let val = op.get("value").cloned().unwrap_or(json!({}));
                        json_merge_path(&mut root, &segs, val)?;
                        applied += 1;
                    }
                    _ => return Err(format!("Unsupported patch op: {}", kind)),
                }
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let out = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())? + "\n";
            fs::write(&target, out).map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true, "format": "json", "path": target.display().to_string(), "applied": applied }).to_string())
        }
        "env" | "toml" => {
            let content = if target.exists() {
                fs::read_to_string(&target).map_err(|e| e.to_string())?
            } else {
                String::new()
            };
            let mut lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
            let mut applied = 0usize;
            for op in ops {
                let kind = op.get("op").and_then(|v| v.as_str()).unwrap_or("set");
                let key = op.get("key").and_then(|v| v.as_str()).ok_or("op.key is required")?;
                let val_str = match op.get("value") {
                    Some(Value::String(s)) => {
                        if eff_fmt == "toml" {
                            serde_json::to_string(s).unwrap_or_else(|_| format!("\"{}\"", s))
                        } else {
                            s.clone()
                        }
                    }
                    Some(v) => v.to_string(),
                    None => String::new(),
                };
                let sep = if eff_fmt == "toml" { " = " } else { "=" };
                let mut found = false;
                let mut i = 0;
                while i < lines.len() {
                    let trimmed = lines[i].trim_start();
                    if !trimmed.starts_with('#') {
                        if let Some((lhs, _)) = trimmed.split_once('=') {
                            if lhs.trim() == key {
                                found = true;
                                if kind == "delete" {
                                    lines.remove(i);
                                    applied += 1;
                                    continue;
                                } else {
                                    lines[i] = format!("{}{}{}", key, sep, val_str);
                                    applied += 1;
                                }
                            }
                        }
                    }
                    i += 1;
                }
                if !found && kind != "delete" {
                    lines.push(format!("{}{}{}", key, sep, val_str));
                    applied += 1;
                }
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let out = if lines.is_empty() { String::new() } else { lines.join("\n") + "\n" };
            fs::write(&target, out).map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true, "format": eff_fmt, "path": target.display().to_string(), "applied": applied }).to_string())
        }
        _ => Err(format!("Unsupported format: {}", eff_fmt)),
    }
}

fn json_set_path(root: &mut Value, segs: &[&str], val: Value) -> Result<(), String> {
    let mut cur = root;
    for seg in &segs[..segs.len() - 1] {
        if !cur.is_object() {
            *cur = json!({});
        }
        cur = cur
            .as_object_mut()
            .unwrap()
            .entry((*seg).to_string())
            .or_insert_with(|| json!({}));
    }
    if !cur.is_object() {
        *cur = json!({});
    }
    cur.as_object_mut()
        .unwrap()
        .insert(segs[segs.len() - 1].to_string(), val);
    Ok(())
}

fn json_delete_path(root: &mut Value, segs: &[&str]) -> bool {
    let mut cur = root;
    for seg in &segs[..segs.len() - 1] {
        match cur.as_object_mut().and_then(|m| m.get_mut(*seg)) {
            Some(next) => cur = next,
            None => return false,
        }
    }
    cur.as_object_mut()
        .and_then(|m| m.remove(segs[segs.len() - 1]))
        .is_some()
}

fn json_merge_path(root: &mut Value, segs: &[&str], val: Value) -> Result<(), String> {
    let mut cur = root;
    for seg in segs {
        if !cur.is_object() {
            *cur = json!({});
        }
        cur = cur
            .as_object_mut()
            .unwrap()
            .entry((*seg).to_string())
            .or_insert_with(|| json!({}));
    }
    if let (Some(dst), Some(src)) = (cur.as_object_mut(), val.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
        Ok(())
    } else {
        *cur = val;
        Ok(())
    }
}
