use crate::policy::Policy;
use crate::tools::mem;
use regex::RegexBuilder;
use rhai::{Array, Dynamic, Engine, Map};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn resolve_path(raw: &str, cwd: &Path) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { cwd.join(p) }
}

fn run_shell_sync(cmd: &str, dir: &Path) -> Map {
    let mut c = if cfg!(windows) {
        let mut x = Command::new("cmd");
        x.args(["/C", &format!("chcp 65001 >nul && {}", cmd)]);
        x
    } else {
        let mut x = Command::new("sh");
        x.args(["-c", cmd]);
        x
    };
    c.current_dir(dir);
    let mut map = Map::new();
    match c.output() {
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1) as i64;
            let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.is_empty() {
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&err);
            }
            map.insert("ok".into(), Dynamic::from(code == 0));
            map.insert("code".into(), Dynamic::from(code));
            map.insert("out".into(), Dynamic::from(combined));
        }
        Err(e) => {
            map.insert("ok".into(), Dynamic::from(false));
            map.insert("code".into(), Dynamic::from(-1_i64));
            map.insert("out".into(), Dynamic::from(format!("exec error: {}", e)));
        }
    }
    map
}

pub async fn turbo_script(args: &Value, cwd: &Path, policy: &Policy) -> Result<String, String> {
    if policy.readonly {
        return Err("Blocked by local policy: turbo_script is disabled in READONLY mode".into());
    }
    let code = args
        .get("code")
        .and_then(|v| v.as_str())
        .ok_or("code (Rhai script string) is required")?
        .to_string();
    let eff_cwd = args
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(|s| resolve_path(s, cwd))
        .unwrap_or_else(|| cwd.to_path_buf());
    let eff_cwd = policy.check_path(&eff_cwd, false)?;
    let max_ops = args
        .get("max_ops")
        .and_then(|v| v.as_u64())
        .unwrap_or(100_000)
        .clamp(1_000, 500_000);
    let policy_owned = policy.clone();

    tokio::task::spawn_blocking(move || {
        let t0 = Instant::now();
        let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let mut engine = Engine::new();
        engine.set_max_operations(max_ops);
        engine.set_max_call_levels(32);
        engine.set_max_string_size(4 * 1024 * 1024);

        // log(msg)
        {
            let logs_c = logs.clone();
            engine.register_fn("log", move |msg: Dynamic| {
                if let Ok(mut g) = logs_c.lock() {
                    if g.len() < 500 {
                        g.push(msg.to_string());
                    }
                }
            });
        }

        // sleep_ms(ms)
        engine.register_fn("sleep_ms", |ms: i64| {
            let clamped = ms.clamp(0, 15_000) as u64;
            std::thread::sleep(Duration::from_millis(clamped));
        });

        // exec(cmd) & exec_in(cmd, dir)
        {
            let base = eff_cwd.clone();
            engine.register_fn("exec", move |cmd: &str| run_shell_sync(cmd, &base));
        }
        {
            let base = eff_cwd.clone();
            let pol = policy_owned.clone();
            engine.register_fn("exec_in", move |cmd: &str, dir: &str| {
                let target = resolve_path(dir, &base);
                match pol.check_path(&target, false) {
                    Ok(valid) => run_shell_sync(cmd, &valid),
                    Err(e) => {
                        let mut m = Map::new();
                        m.insert("ok".into(), Dynamic::from(false));
                        m.insert("code".into(), Dynamic::from(-1_i64));
                        m.insert("out".into(), Dynamic::from(e));
                        m
                    }
                }
            });
        }

        // read(path)
        {
            let base = eff_cwd.clone();
            let pol = policy_owned.clone();
            engine.register_fn("read", move |path: &str| -> String {
                let p = resolve_path(path, &base);
                match pol.check_path(&p, false).and_then(|vp| fs::read_to_string(vp).map_err(|e| e.to_string())) {
                    Ok(s) => s,
                    Err(e) => format!("__ERROR__: {}", e),
                }
            });
        }

        // exists(path)
        {
            let base = eff_cwd.clone();
            let pol = policy_owned.clone();
            engine.register_fn("exists", move |path: &str| -> bool {
                let p = resolve_path(path, &base);
                pol.check_path(&p, false).map(|vp| vp.exists()).unwrap_or(false)
            });
        }

        // write(path, content)
        {
            let base = eff_cwd.clone();
            let pol = policy_owned.clone();
            engine.register_fn("write", move |path: &str, content: &str| -> bool {
                let p = resolve_path(path, &base);
                match pol.check_path(&p, true) {
                    Ok(vp) => {
                        if let Some(parent) = vp.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        fs::write(vp, content).is_ok()
                    }
                    Err(_) => false,
                }
            });
        }

        // edit(path, old, new)
        {
            let base = eff_cwd.clone();
            let pol = policy_owned.clone();
            engine.register_fn("edit", move |path: &str, old: &str, new: &str| -> bool {
                let p = resolve_path(path, &base);
                let Ok(vp) = pol.check_path(&p, true) else { return false; };
                let Ok(content) = fs::read_to_string(&vp) else { return false; };
                if !content.contains(old) {
                    return false;
                }
                let updated = content.replacen(old, new, 1);
                fs::write(vp, updated).is_ok()
            });
        }

        // grep(pattern, path) -> Array of "line: text"
        {
            let base = eff_cwd.clone();
            let pol = policy_owned.clone();
            engine.register_fn("grep", move |pattern: &str, path: &str| -> Array {
                let mut out = Array::new();
                let Ok(re) = RegexBuilder::new(pattern).case_insensitive(true).build() else {
                    return out;
                };
                let p = resolve_path(path, &base);
                let Ok(vp) = pol.check_path(&p, false) else { return out; };
                let Ok(content) = fs::read_to_string(&vp) else { return out; };
                for (i, line) in content.lines().enumerate() {
                    if re.is_match(line) {
                        out.push(Dynamic::from(format!("{}: {}", i + 1, line)));
                        if out.len() >= 200 {
                            break;
                        }
                    }
                }
                out
            });
        }

        // Memory Handle Pool helpers
        engine.register_fn("mem_put", |label: &str, text: &str| -> String {
            let (h, _summary) = mem::put(label, text.to_string());
            h
        });
        engine.register_fn("mem_get", |handle: &str| -> String {
            mem::get_text(handle).unwrap_or_default()
        });
        engine.register_fn("mem_grep", |handle: &str, pattern: &str| -> String {
            mem::grep_handle(handle, pattern, 50).unwrap_or_else(|e| e)
        });

        let eval_res = engine.eval::<Dynamic>(&code);
        let elapsed_ms = t0.elapsed().as_millis() as u64;
        let captured_logs = logs.lock().map(|g| g.clone()).unwrap_or_default();

        match eval_res {
            Ok(val) => {
                let result_str = if val.is_unit() {
                    String::new()
                } else {
                    val.to_string()
                };
                Ok(json!({
                    "ok": true,
                    "elapsedMs": elapsed_ms,
                    "result": result_str,
                    "logs": captured_logs,
                })
                .to_string())
            }
            Err(e) => Err(format!("Rhai script error ({}ms): {}", elapsed_ms, e)),
        }
    })
    .await
    .map_err(|e| format!("Script task join error: {}", e))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rhai_script_loops_and_edits_locally() {
        let dir = std::env::temp_dir().join(format!("pcc-rhai-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("sample.txt");
        fs::write(&f, "hello v2\nvalue=10\n").unwrap();
        let pol = Policy::new(false, true, vec![], vec![]);

        let script = r#"
            let before = read("sample.txt");
            let changed = edit("sample.txt", "hello v2", "hello v3");
            let hits = grep("hello", "sample.txt");
            let h = mem_put("script-out", before);
            log("stored=" + h);
            "changed=" + changed + " hits=" + hits.len()
        "#;
        let out = turbo_script(&json!({ "code": script }), &dir, &pol).await.unwrap();
        assert!(out.contains("\"ok\":true"));
        assert!(out.contains("changed=true hits=1"));
        assert!(fs::read_to_string(&f).unwrap().contains("hello v3"));
        let _ = fs::remove_dir_all(&dir);
    }
}
