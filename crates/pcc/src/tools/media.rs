use crate::config::config_dir;
use crate::policy::Policy;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn turbo_screenshot(args: &Value) -> Result<Value, String> {
    let max_bytes = args.get("max_bytes").and_then(|v| v.as_u64()).unwrap_or(1_500_000) as usize;
    let tmp = std::env::temp_dir().join(format!("pcc-shot-{}.png", uuid::Uuid::new_v4()));

    #[cfg(target_os = "linux")]
    let captured = {
        let mut ok = false;
        let cmds: &[(&str, &[&str])] = &[
            ("grim", &[]),
            ("spectacle", &["-b", "-n", "-o"]),
            ("gnome-screenshot", &["-f"]),
            ("scrot", &[]),
        ];
        for (bin, extra) in cmds {
            let mut c = Command::new(bin);
            for a in *extra {
                c.arg(a);
            }
            c.arg(&tmp);
            if c.status().map(|s| s.success()).unwrap_or(false) && tmp.exists() {
                ok = true;
                break;
            }
        }
        ok
    };

    #[cfg(target_os = "macos")]
    let captured = Command::new("screencapture")
        .args(["-x"])
        .arg(&tmp)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    #[cfg(target_os = "windows")]
    let captured = {
        let ps = format!(
            "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; \
             $b=[System.Windows.Forms.SystemInformation]::VirtualScreen; \
             $bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height; \
             $g=[System.Drawing.Graphics]::FromImage($bmp); \
             $g.CopyFromScreen($b.Left,$b.Top,0,0,$bmp.Size); \
             $bmp.Save('{}',[System.Drawing.Imaging.ImageFormat]::Png);",
            tmp.display().to_string().replace('\'', "''")
        );
        Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };

    if !captured || !tmp.exists() {
        let _ = fs::remove_file(&tmp);
        return Err("Screenshot capture failed (no supported screenshot utility found)".into());
    }

    let bytes = fs::read(&tmp).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&tmp);
    if bytes.len() > max_bytes * 2 {
        return Err(format!("Captured screenshot ({} bytes) exceeds limit", bytes.len()));
    }
    Ok(json!({
        "content": [
            { "type": "text", "text": format!("Captured screenshot ({} bytes, PNG)", bytes.len()) },
            { "type": "image", "data": B64.encode(&bytes), "mimeType": "image/png" }
        ],
        "isError": false
    }))
}

pub fn turbo_annotate(args: &Value) -> Result<String, String> {
    let bin_name = if cfg!(target_os = "macos") {
        "pcc-overlay-macos"
    } else if cfg!(windows) {
        "pcc-overlay.exe"
    } else {
        "pcc-overlay"
    };
    let candidate = config_dir().join("bin").join(bin_name);
    if !candidate.exists() {
        return Err(format!(
            "HUD overlay binary not installed at {} (install pcc-overlay to enable turbo_annotate)",
            candidate.display()
        ));
    }
    let payload = serde_json::to_string(args).map_err(|e| e.to_string())?;
    let mut child = Command::new(&candidate)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed launching overlay: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    Ok(json!({ "ok": true, "overlay": candidate.display().to_string() }).to_string())
}

pub fn turbo_file_transfer(args: &Value, cwd: &Path, policy: &Policy) -> Result<String, String> {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("stat");
    let raw_path = args.get("path").and_then(|v| v.as_str()).ok_or("path is required")?;
    let p = {
        let pb = PathBuf::from(raw_path);
        if pb.is_absolute() { pb } else { cwd.join(pb) }
    };
    let is_write = action == "upload";
    let target = policy.check_path(&p, is_write)?;

    match action {
        "stat" => {
            let mut f = File::open(&target).map_err(|e| e.to_string())?;
            let size = f.metadata().map_err(|e| e.to_string())?.len();
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 65536];
            loop {
                let n = f.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 { break; }
                hasher.update(&buf[..n]);
            }
            Ok(json!({
                "path": target.display().to_string(),
                "size": size,
                "sha256": format!("{:x}", hasher.finalize()),
            })
            .to_string())
        }
        "download" => {
            let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
            let length = args.get("length").and_then(|v| v.as_u64()).unwrap_or(524288).clamp(1, 4_194_304) as usize;
            let mut f = File::open(&target).map_err(|e| e.to_string())?;
            let total = f.metadata().map_err(|e| e.to_string())?.len();
            f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; length];
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            buf.truncate(n);
            let sha = format!("{:x}", Sha256::digest(&buf));
            Ok(json!({
                "path": target.display().to_string(),
                "offset": offset,
                "bytesRead": n,
                "totalBytes": total,
                "eof": offset + (n as u64) >= total,
                "chunkSha256": sha,
                "dataBase64": B64.encode(&buf),
            })
            .to_string())
        }
        "upload" => {
            let data_b64 = args.get("data_base64").and_then(|v| v.as_str()).ok_or("data_base64 is required")?;
            let append = args.get("append").and_then(|v| v.as_bool()).unwrap_or(false);
            let expected_sha = args.get("sha256").and_then(|v| v.as_str());
            let bytes = B64.decode(data_b64).map_err(|e| format!("Invalid base64: {}", e))?;
            let actual_sha = format!("{:x}", Sha256::digest(&bytes));
            if let Some(exp) = expected_sha {
                if !exp.is_empty() && !exp.eq_ignore_ascii_case(&actual_sha) {
                    return Err(format!("SHA-256 mismatch: expected {}, got {}", exp, actual_sha));
                }
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            if append {
                let mut f = fs::OpenOptions::new().create(true).append(true).open(&target).map_err(|e| e.to_string())?;
                f.write_all(&bytes).map_err(|e| e.to_string())?;
            } else {
                fs::write(&target, &bytes).map_err(|e| e.to_string())?;
            }
            Ok(json!({
                "ok": true,
                "path": target.display().to_string(),
                "bytesWritten": bytes.len(),
                "sha256": actual_sha,
            })
            .to_string())
        }
        _ => Err(format!("Unsupported turbo_file_transfer action: {}", action)),
    }
}
