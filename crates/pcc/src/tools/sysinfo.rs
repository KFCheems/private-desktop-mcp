use crate::config::{arch_name, hostname, platform_name, username, HistoryStore, PKG_VERSION};
use crate::index::WorkspaceIndex;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

pub fn turbo_sysinfo(args: &Value, cwd: &Path, index: &WorkspaceIndex, history: &HistoryStore) -> Result<String, String> {
    let include_processes = args.get("include_processes").and_then(|v| v.as_bool()).unwrap_or(false);
    let process_filter = args.get("process_filter").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
    let process_limit = args.get("process_limit").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 500) as usize;
    let include_history = args.get("include_history").and_then(|v| v.as_bool()).unwrap_or(false);
    let history_limit = args.get("history_limit").and_then(|v| v.as_u64()).unwrap_or(30).clamp(1, 500) as usize;

    let idx = index.stats();
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);

    let mut out = json!({
        "engine": "pcc-rust-v2",
        "version": PKG_VERSION,
        "hostname": hostname(),
        "username": username(),
        "platform": platform_name(),
        "arch": arch_name(),
        "cpus": cpus,
        "cwd": cwd.display().to_string(),
        "pid": std::process::id(),
        "index": {
            "files": idx.files,
            "symbols": idx.symbols,
            "truncated": idx.truncated,
            "buildMs": idx.elapsed_ms,
        }
    });

    if let Some((total_kb, avail_kb)) = read_linux_meminfo() {
        out["memory"] = json!({
            "totalMiB": total_kb / 1024,
            "availableMiB": avail_kb / 1024,
        });
    }

    if include_processes {
        let (engine, procs) = list_processes(&process_filter, process_limit);
        out["processes"] = json!({
            "engine": engine,
            "count": procs.len(),
            "items": procs,
        });
    }

    if include_history {
        let items = history.recent(history_limit);
        out["history"] = json!({
            "file": history.file_path().display().to_string(),
            "count": items.len(),
            "items": items,
        });
    }

    Ok(serde_json::to_string_pretty(&out).unwrap())
}

fn read_linux_meminfo() -> Option<(u64, u64)> {
    let raw = fs::read_to_string("/proc/meminfo").ok()?;
    let mut total = 0u64;
    let mut avail = 0u64;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        }
    }
    if total > 0 { Some((total, avail)) } else { None }
}

fn list_processes(filter: &str, limit: usize) -> (&'static str, Vec<Value>) {
    #[cfg(target_os = "linux")]
    {
        let mut procs = Vec::new();
        if let Ok(rd) = fs::read_dir("/proc") {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let Ok(pid) = name.parse::<u32>() else { continue; };
                let p = entry.path();
                let comm = fs::read_to_string(p.join("comm")).unwrap_or_default().trim().to_string();
                let cmdline = fs::read(p.join("cmdline"))
                    .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
                    .unwrap_or_default();
                let hay = format!("{} {}", comm, cmdline).to_ascii_lowercase();
                if !filter.is_empty() && !hay.contains(filter) {
                    continue;
                }
                let rss_kb = fs::read_to_string(p.join("status"))
                    .ok()
                    .and_then(|s| {
                        s.lines()
                            .find(|l| l.starts_with("VmRSS:"))
                            .and_then(|l| l.split_whitespace().nth(1))
                            .and_then(|v| v.parse::<u64>().ok())
                    })
                    .unwrap_or(0);
                procs.push(json!({
                    "pid": pid,
                    "name": comm,
                    "rssMiB": (rss_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                    "cmd": cmdline.chars().take(180).collect::<String>(),
                }));
                if procs.len() >= limit {
                    break;
                }
            }
        }
        return ("procfs", procs);
    }

    #[cfg(target_os = "macos")]
    {
        let mut procs = Vec::new();
        if let Ok(out) = std::process::Command::new("ps").args(["-eo", "pid=,rss=,comm=,args="]).output() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 3 { continue; }
                let pid = parts[0].parse::<u32>().unwrap_or(0);
                let rss_kb = parts[1].parse::<u64>().unwrap_or(0);
                let name = parts[2];
                let cmd = parts[3..].join(" ");
                let hay = format!("{} {}", name, cmd).to_ascii_lowercase();
                if !filter.is_empty() && !hay.contains(filter) { continue; }
                procs.push(json!({
                    "pid": pid,
                    "name": name,
                    "rssMiB": (rss_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                    "cmd": cmd.chars().take(180).collect::<String>(),
                }));
                if procs.len() >= limit { break; }
            }
        }
        return ("ps", procs);
    }

    #[cfg(windows)]
    {
        let mut procs = Vec::new();
        if let Ok(out) = std::process::Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let cols: Vec<&str> = line.split("\",\"").map(|s| s.trim_matches('"')).collect();
                if cols.len() < 5 { continue; }
                let name = cols[0];
                let pid = cols[1].parse::<u32>().unwrap_or(0);
                if !filter.is_empty() && !name.to_ascii_lowercase().contains(filter) { continue; }
                procs.push(json!({ "pid": pid, "name": name, "mem": cols[4] }));
                if procs.len() >= limit { break; }
            }
        }
        return ("tasklist", procs);
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (filter, limit);
        ("unsupported", Vec::new())
    }
}
