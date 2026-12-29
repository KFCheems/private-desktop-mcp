use crate::policy::Policy;
use crate::tools::exec::JobManager;
use regex::RegexBuilder;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

fn resolve_path(raw: &str, cwd: &Path) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { cwd.join(p) }
}

pub async fn turbo_await(
    args: &Value,
    cwd: &Path,
    lane: &str,
    policy: &Policy,
    jobs: &JobManager,
) -> Result<String, String> {
    let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("port");
    let timeout_ms = args
        .get("timeout_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(30_000)
        .clamp(200, 300_000);
    let interval_ms = args
        .get("interval_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(200)
        .clamp(50, 10_000);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let t0 = Instant::now();

    match kind {
        "port" => {
            let host = args.get("host").and_then(|v| v.as_str()).unwrap_or("127.0.0.1");
            let port = args
                .get("port")
                .and_then(|v| v.as_u64())
                .ok_or("port is required for kind='port'")? as u16;
            let addr = format!("{}:{}", host, port);
            let mut attempts = 0u32;
            loop {
                attempts += 1;
                if let Ok(Ok(_)) = tokio::time::timeout(
                    Duration::from_millis(500),
                    tokio::net::TcpStream::connect(&addr),
                )
                .await
                {
                    return Ok(json!({
                        "ok": true,
                        "kind": "port",
                        "addr": addr,
                        "attempts": attempts,
                        "elapsedMs": t0.elapsed().as_millis() as u64,
                    })
                    .to_string());
                }
                if Instant::now() >= deadline {
                    return Err(format!("Timed out after {}ms waiting for TCP port {}", timeout_ms, addr));
                }
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
        }
        "file" => {
            let raw_path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or("path is required for kind='file'")?;
            let target = policy.check_path(&resolve_path(raw_path, cwd), false)?;
            let wait_change = args.get("wait_change").and_then(|v| v.as_bool()).unwrap_or(false);
            let pattern = args.get("pattern").and_then(|v| v.as_str());
            let re = match pattern {
                Some(p) if !p.is_empty() => Some(
                    RegexBuilder::new(p)
                        .case_insensitive(true)
                        .build()
                        .map_err(|e| format!("Invalid regex: {}", e))?,
                ),
                _ => None,
            };
            let initial_mtime: Option<SystemTime> = fs::metadata(&target).ok().and_then(|m| m.modified().ok());
            loop {
                if let Ok(meta) = fs::metadata(&target) {
                    let changed = !wait_change || meta.modified().ok() != initial_mtime;
                    if changed {
                        if let Some(ref rx) = re {
                            if let Ok(text) = fs::read_to_string(&target) {
                                if let Some(m) = text.lines().find(|l| rx.is_match(l)) {
                                    return Ok(json!({
                                        "ok": true,
                                        "kind": "file",
                                        "path": target.display().to_string(),
                                        "matchedLine": m,
                                        "elapsedMs": t0.elapsed().as_millis() as u64,
                                    })
                                    .to_string());
                                }
                            }
                        } else {
                            return Ok(json!({
                                "ok": true,
                                "kind": "file",
                                "path": target.display().to_string(),
                                "size": meta.len(),
                                "elapsedMs": t0.elapsed().as_millis() as u64,
                            })
                            .to_string());
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Timed out after {}ms waiting for file {}",
                        timeout_ms,
                        target.display()
                    ));
                }
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
        }
        "job" => {
            let job_id = args
                .get("job_id")
                .and_then(|v| v.as_str())
                .ok_or("job_id is required for kind='job'")?;
            let pattern = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
            let tail_lines = args.get("tail_lines").and_then(|v| v.as_u64()).unwrap_or(60) as usize;
            let re = if !pattern.is_empty() {
                Some(
                    RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .build()
                        .map_err(|e| format!("Invalid regex: {}", e))?,
                )
            } else {
                None
            };
            loop {
                let raw = jobs
                    .job_action(
                        &json!({ "action": "output", "job_id": job_id, "offset": 0, "length": 131072 }),
                        lane,
                    )
                    .await?;
                let parsed: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
                let done = parsed.get("done").and_then(|v| v.as_bool()).unwrap_or(false);
                let out = parsed.get("output").and_then(|v| v.as_str()).unwrap_or("");
                let matched = re.as_ref().and_then(|rx| out.lines().find(|l| rx.is_match(l)).map(|s| s.to_string()));
                if done || matched.is_some() {
                    let lines: Vec<&str> = out.lines().collect();
                    let start = lines.len().saturating_sub(tail_lines);
                    return Ok(json!({
                        "ok": true,
                        "kind": "job",
                        "jobId": job_id,
                        "done": done,
                        "exitCode": parsed.get("exit_code").cloned().unwrap_or(Value::Null),
                        "matchedLine": matched,
                        "tail": lines[start..].join("\n"),
                        "elapsedMs": t0.elapsed().as_millis() as u64,
                    })
                    .to_string());
                }
                if Instant::now() >= deadline {
                    return Err(format!("Timed out after {}ms waiting for job {}", timeout_ms, job_id));
                }
                tokio::time::sleep(Duration::from_millis(interval_ms.max(250))).await;
            }
        }
        "exec_until" => {
            if policy.readonly {
                return Err("Blocked by local policy: exec_until disabled in READONLY mode".into());
            }
            let command = args
                .get("command")
                .and_then(|v| v.as_str())
                .ok_or("command is required for kind='exec_until'")?;
            let pattern = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
            let re = if !pattern.is_empty() {
                Some(
                    RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .build()
                        .map_err(|e| format!("Invalid regex: {}", e))?,
                )
            } else {
                None
            };
            let mut attempts = 0u32;
            loop {
                attempts += 1;
                let res = jobs
                    .exec(
                        &json!({
                            "command": command,
                            "cwd": args.get("cwd").cloned().unwrap_or(Value::Null),
                            "warm": true,
                            "yield_after_ms": 15000
                        }),
                        cwd,
                        lane,
                        policy,
                    )
                    .await?;
                let ok_exit = res.starts_with("[EXIT 0 ");
                let pat_ok = match &re {
                    Some(rx) => rx.is_match(&res),
                    None => true,
                };
                if ok_exit && pat_ok {
                    return Ok(json!({
                        "ok": true,
                        "kind": "exec_until",
                        "attempts": attempts,
                        "elapsedMs": t0.elapsed().as_millis() as u64,
                        "output": res,
                    })
                    .to_string());
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Timed out after {}ms ({} attempts); last output:\n{}",
                        timeout_ms, attempts, res
                    ));
                }
                tokio::time::sleep(Duration::from_millis(interval_ms.max(300))).await;
            }
        }
        _ => Err(format!("Unsupported turbo_await kind: {}", kind)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn await_port_and_file_trigger_immediately() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let pol = Policy::new(false, true, vec![], vec![]);
        let jobs = JobManager::new();
        let cwd = std::env::temp_dir();

        let res = turbo_await(
            &json!({ "kind": "port", "port": port, "timeout_ms": 2000 }),
            &cwd,
            "test",
            &pol,
            &jobs,
        )
        .await
        .unwrap();
        assert!(res.contains("\"ok\":true"));

        let f = cwd.join(format!("pcc-await-{}.txt", uuid::Uuid::new_v4()));
        fs::write(&f, "booting...\nREADY_NOW\n").unwrap();
        let fres = turbo_await(
            &json!({ "kind": "file", "path": f.to_string_lossy(), "pattern": "READY_NOW", "timeout_ms": 2000 }),
            &cwd,
            "test",
            &pol,
            &jobs,
        )
        .await
        .unwrap();
        assert!(fres.contains("READY_NOW"));
        let _ = fs::remove_file(&f);
    }
}
