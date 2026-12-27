use crate::policy::Policy;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn turbo_git(args: &Value, default_cwd: &Path, policy: &Policy) -> Result<String, String> {
    let op = args.get("op").and_then(|v| v.as_str()).unwrap_or("status");
    let raw_cwd = args.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
    let cwd = if raw_cwd.is_empty() {
        default_cwd.to_path_buf()
    } else {
        let p = PathBuf::from(raw_cwd);
        if p.is_absolute() { p } else { default_cwd.join(p) }
    };
    let cwd = policy.check_path(&cwd, false)?;

    let mut cmd = Command::new("git");
    cmd.current_dir(&cwd);
    match op {
        "status" => { cmd.args(["status", "--short", "--branch"]); }
        "diff" => {
            cmd.arg("diff");
            if args.get("staged").and_then(|v| v.as_bool()).unwrap_or(false) {
                cmd.arg("--staged");
            }
            if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                if !p.is_empty() {
                    cmd.arg("--").arg(p);
                }
            }
        }
        "log" => {
            let n = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(15).clamp(1, 100);
            cmd.args(["log", &format!("-n{}", n), "--oneline", "--decorate"]);
        }
        _ => return Err(format!("Unsupported turbo_git op: {}", op)),
    }

    let out = cmd.output().map_err(|e| format!("git failed: {}", e))?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && !err.is_empty() {
        return Err(err.to_string());
    }
    if text.len() > 262144 {
        let mut cut = 262144;
        while cut > 0 && !text.is_char_boundary(cut) { cut -= 1; }
        text.truncate(cut);
        text.push_str("\n[TRUNCATED]");
    }
    Ok(text)
}
