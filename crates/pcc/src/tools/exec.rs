use crate::policy::Policy;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

pub fn strip_ansi_codes(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"\x1B\[[0-?]*[ -/]*[@-~]|\x1B\][^\x07\x1B]*(?:\x07|\x1B\\)|\x1B[@-Z\\-_]").unwrap()
    });
    re.replace_all(s, "").into_owned()
}

/// Collapse `\r` progress-bar spam, apply optional regex grep and tail_lines truncation.
pub fn postprocess_output(
    raw: &str,
    strip_ansi: bool,
    compact: bool,
    grep_pattern: Option<&str>,
    tail_lines: Option<usize>,
) -> String {
    let mut s = if strip_ansi {
        strip_ansi_codes(raw)
    } else {
        raw.to_string()
    };

    if compact {
        let mut out_lines: Vec<&str> = Vec::new();
        let mut blank_run = 0usize;
        for raw_line in s.split('\n') {
            // Keep only the final overwritten segment after '\r' (progress bars)
            let cleaned = match raw_line.rfind('\r') {
                Some(idx) => {
                    let after = &raw_line[idx + 1..];
                    if after.is_empty() {
                        raw_line.trim_end_matches('\r')
                    } else {
                        after
                    }
                }
                None => raw_line,
            };
            if cleaned.trim().is_empty() {
                blank_run += 1;
                if blank_run <= 1 {
                    out_lines.push("");
                }
            } else {
                blank_run = 0;
                out_lines.push(cleaned);
            }
        }
        s = out_lines.join("\n");
    }

    if let Some(pat) = grep_pattern.filter(|p| !p.is_empty()) {
        if let Ok(re) = Regex::new(pat) {
            let matched: Vec<&str> = s.lines().filter(|l| re.is_match(l)).collect();
            s = matched.join("\n");
        }
    }

    if let Some(n) = tail_lines.filter(|&n| n > 0) {
        let lines: Vec<&str> = s.lines().collect();
        if lines.len() > n {
            let omitted = lines.len() - n;
            s = format!("[... omitted {} lines ...]\n{}", omitted, lines[omitted..].join("\n"));
        }
    }

    s
}

/// Strip Windows extended-length verbatim prefix (`\\?\`) because `cmd.exe` rejects UNC current directories.
fn strip_verbatim_prefix(p: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    p.to_path_buf()
}

struct WarmShell {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    line_rx: tokio::sync::mpsc::UnboundedReceiver<String>,
    pid: Option<u32>,
}

impl WarmShell {
    async fn spawn(initial_cwd: &Path) -> Result<Self, String> {
        let clean_cwd = strip_verbatim_prefix(initial_cwd);
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("cmd.exe");
            c.args(["/D", "/Q", "/V:ON"]);
            c
        } else {
            let sh = if Path::new("/bin/bash").exists() { "/bin/bash" } else { "/bin/sh" };
            let mut c = Command::new(sh);
            if sh.ends_with("bash") {
                c.args(["--norc", "--noprofile"]);
            }
            c
        };
        cmd.current_dir(&clean_cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|e| format!("Failed spawning warm shell: {}", e))?;
        let pid = child.id();
        let mut stdin = child.stdin.take().ok_or("Warm shell missing stdin")?;
        let stdout = child.stdout.take().ok_or("Warm shell missing stdout")?;
        let stderr = child.stderr.take().ok_or("Warm shell missing stderr")?;

        let (tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let tx_out = tx.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, BufReader};
            let mut reader = BufReader::new(stdout);
            let mut buf = Vec::with_capacity(4096);
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf).into_owned();
                        if tx_out.send(line).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, BufReader};
            let mut reader = BufReader::new(stderr);
            let mut buf = Vec::with_capacity(4096);
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf).into_owned();
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // On Windows, switch to UTF-8 + silent echo and drain the initial cmd.exe banner/prompt once.
        if cfg!(windows) {
            let init_marker = "__PCC_WARM_INIT_OK__";
            let init_cmd = format!("@echo off\r\nchcp 65001 >nul 2>&1\r\necho {}\r\n", init_marker);
            let _ = stdin.write_all(init_cmd.as_bytes()).await;
            let _ = stdin.flush().await;
            let dl = Instant::now() + Duration::from_secs(5);
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                match tokio::time::timeout(rem, line_rx.recv()).await {
                    Ok(Some(line)) if line.contains(init_marker) => break,
                    Ok(Some(_)) => continue,
                    _ => break,
                }
            }
        }

        Ok(Self { child, stdin, line_rx, pid })
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

struct JobState {
    id: String,
    command: String,
    lane: String,
    pty: bool,
    pid: Option<u32>,
    started: Instant,
    done: bool,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    last_output_at: Instant,
    stdin_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
}

#[derive(Clone, Default)]
pub struct JobManager {
    jobs: Arc<Mutex<HashMap<String, Arc<Mutex<JobState>>>>>,
    warm_shells: Arc<tokio::sync::Mutex<HashMap<String, WarmShell>>>,
}

impl JobManager {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_job(&self, job_id: String, state: Arc<Mutex<JobState>>) {
        const MAX_COMPLETED_JOBS: usize = 64;
        let mut map = self.jobs.lock().unwrap();
        map.insert(job_id, state);
        if map.len() > MAX_COMPLETED_JOBS {
            let mut completed: Vec<(String, Instant)> = map
                .iter()
                .filter_map(|(k, v)| {
                    let g = v.lock().unwrap();
                    if g.done { Some((k.clone(), g.started)) } else { None }
                })
                .collect();
            if completed.len() > MAX_COMPLETED_JOBS {
                completed.sort_by_key(|(_, started)| *started);
                let to_drop = completed.len() - MAX_COMPLETED_JOBS;
                for (k, _) in completed.into_iter().take(to_drop) {
                    map.remove(&k);
                }
            }
        }
    }

    pub async fn exec(&self, args: &Value, default_cwd: &Path, lane: &str, policy: &Policy) -> Result<String, String> {
        let command = args.get("command").and_then(|v| v.as_str()).ok_or("command is required")?;
        let cwd_raw = args.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
        let cwd = if cwd_raw.is_empty() {
            default_cwd.to_path_buf()
        } else {
            let p = PathBuf::from(cwd_raw);
            if p.is_absolute() { p } else { default_cwd.join(p) }
        };
        let cwd = strip_verbatim_prefix(&policy.check_path(&cwd, false)?);
        let background = args.get("background").and_then(|v| v.as_bool()).unwrap_or(false);
        let pty_mode = args.get("pty").and_then(|v| v.as_bool()).unwrap_or(false);
        let cols = args.get("cols").and_then(|v| v.as_u64()).unwrap_or(120).clamp(20, 400) as u16;
        let rows = args.get("rows").and_then(|v| v.as_u64()).unwrap_or(36).clamp(5, 200) as u16;
        let strip_ansi = args.get("strip_ansi").and_then(|v| v.as_bool()).unwrap_or(false);
        let compact = args.get("compact").and_then(|v| v.as_bool()).unwrap_or(false);
        let grep_pattern = args.get("grep_pattern").and_then(|v| v.as_str()).map(|s| s.to_string());
        let tail_lines = args.get("tail_lines").and_then(|v| v.as_u64()).map(|n| n as usize);
        let stateful = args.get("stateful").and_then(|v| v.as_bool()).unwrap_or(false);
        let yield_after_ms = args.get("yield_after_ms").and_then(|v| v.as_u64()).unwrap_or(25000).clamp(100, 55000);
        let max_bytes = args.get("max_output_bytes").and_then(|v| v.as_u64()).unwrap_or(262144).clamp(1024, 2097152) as usize;

        let shell_override = args.get("shell").and_then(|v| v.as_str()).map(|s| s.to_string());
        let mut extra_env = Vec::new();
        if let Some(env_map) = args.get("env").and_then(|v| v.as_object()) {
            for (k, v) in env_map {
                if let Some(sv) = v.as_str() {
                    extra_env.push((k.clone(), sv.to_string()));
                }
            }
        }

        // Fast-path: Persistent Warm Shell Pool (< 2ms local execution, zero fork/exec overhead)
        let use_warm = args
            .get("warm")
            .and_then(|v| v.as_bool())
            .unwrap_or(true)
            && !pty_mode
            && !background
            && shell_override.is_none()
            && extra_env.is_empty();

        if use_warm {
            let lane_key = if lane.is_empty() { "default" } else { lane }.to_string();
            let mut shell_opt = {
                let mut pool = self.warm_shells.lock().await;
                pool.remove(&lane_key)
            };
            let mut sh = match shell_opt.take() {
                Some(mut existing) => {
                    if existing.is_alive() {
                        existing
                    } else {
                        WarmShell::spawn(&cwd).await?
                    }
                }
                None => WarmShell::spawn(&cwd).await?,
            };

            let started = Instant::now();
            let token = &uuid::Uuid::new_v4().to_string()[..8];
            let marker_prefix = format!("__PCC_WARM_{}__", token);
            let script = if cfg!(windows) {
                let cd_part = if !cwd_raw.is_empty() || !stateful {
                    format!("cd /d \"{}\"\r\n", cwd.display())
                } else {
                    String::new()
                };
                format!(
                    "{}{}\r\nset __pcc_rc=!ERRORLEVEL!\r\necho.\r\necho {}!__pcc_rc!\r\n",
                    cd_part, command, marker_prefix
                )
            } else {
                let cd_part = if !cwd_raw.is_empty() || !stateful {
                    format!("cd {} && ", shell_single_quote(&cwd.to_string_lossy()))
                } else {
                    String::new()
                };
                format!(
                    "{}{{ {}; }} 2>&1\n__pcc_rc=$?\nprintf '\\n{}{}\\n' \"$__pcc_rc\"\n",
                    cd_part, command, marker_prefix, "%d"
                )
            };

            if sh.stdin.write_all(script.as_bytes()).await.is_ok() && sh.stdin.flush().await.is_ok() {
                let deadline = Instant::now() + Duration::from_millis(yield_after_ms);
                let mut out = String::new();
                let mut exit_code: Option<i32> = None;
                let mut eof = false;

                loop {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let rem = deadline - now;
                    match tokio::time::timeout(rem, sh.line_rx.recv()).await {
                        Ok(Some(line)) => {
                            let trimmed = line.trim();
                            if let Some(pos) = trimmed.find(&marker_prefix) {
                                let rc_str = trimmed[pos + marker_prefix.len()..].trim();
                                if let Ok(code) = rc_str.parse::<i32>() {
                                    exit_code = Some(code);
                                    break;
                                }
                            }
                            if out.len() < max_bytes {
                                out.push_str(&line);
                            }
                        }
                        Ok(None) => {
                            eof = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }

                if let Some(code) = exit_code {
                    // Return healthy warm shell to lane pool
                    if sh.is_alive() {
                        let mut pool = self.warm_shells.lock().await;
                        pool.insert(lane_key, sh);
                    }
                    let trimmed_out = out.strip_suffix('\n').unwrap_or(&out);
                    let processed = postprocess_output(
                        trimmed_out,
                        strip_ansi,
                        compact,
                        grep_pattern.as_deref(),
                        tail_lines,
                    );
                    return Ok(format!(
                        "[EXIT {} elapsed={}ms warm=true]\n{}",
                        code,
                        started.elapsed().as_millis(),
                        processed
                    ));
                }

                if eof {
                    let code = sh.child.wait().await.ok().and_then(|s| s.code()).unwrap_or(-1);
                    let processed = postprocess_output(
                        &out,
                        strip_ansi,
                        compact,
                        grep_pattern.as_deref(),
                        tail_lines,
                    );
                    return Ok(format!(
                        "[EXIT {} elapsed={}ms warm=true]\n{}",
                        code,
                        started.elapsed().as_millis(),
                        processed
                    ));
                }

                // Exceeded yield_after_ms: promote this busy warm shell to a tracked background job
                // (next command on this lane will automatically spawn a fresh warm shell)
                let job_id = format!("job_{}", &uuid::Uuid::new_v4().to_string()[..8]);
                let pid = sh.pid;
                let state = Arc::new(Mutex::new(JobState {
                    id: job_id.clone(),
                    command: command.to_string(),
                    lane: lane.to_string(),
                    pty: false,
                    pid,
                    started,
                    done: false,
                    exit_code: None,
                    stdout: out.clone(),
                    stderr: String::new(),
                    last_output_at: Instant::now(),
                    stdin_tx: None,
                }));
                self.insert_job(job_id.clone(), state.clone());
                let st_bg = state.clone();
                let marker_bg = marker_prefix.clone();
                tokio::spawn(async move {
                    let mut sh = sh;
                    while let Some(line) = sh.line_rx.recv().await {
                        let trimmed = line.trim();
                        if let Some(pos) = trimmed.find(&marker_bg) {
                            let rc_str = trimmed[pos + marker_bg.len()..].trim();
                            if let Ok(code) = rc_str.parse::<i32>() {
                                {
                                    let mut g = st_bg.lock().unwrap();
                                    g.done = true;
                                    g.exit_code = Some(code);
                                }
                                let _ = sh.child.kill().await;
                                return;
                            }
                        }
                        let mut g = st_bg.lock().unwrap();
                        if g.stdout.len() < max_bytes {
                            g.stdout.push_str(&line);
                        }
                        g.last_output_at = Instant::now();
                    }
                    let code = sh.child.wait().await.ok().and_then(|s| s.code()).unwrap_or(-1);
                    let mut g = st_bg.lock().unwrap();
                    g.done = true;
                    g.exit_code = Some(code);
                });
                let processed = postprocess_output(
                    &out,
                    strip_ansi,
                    compact,
                    grep_pattern.as_deref(),
                    tail_lines,
                );
                return Ok(format!(
                    "[BACKGROUND promoted job_id={} elapsed={}ms pid={:?}]\n{}",
                    job_id,
                    started.elapsed().as_millis(),
                    pid,
                    processed
                ));
            }
        }

        let job_id = format!("job_{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

        let state = Arc::new(Mutex::new(JobState {
            id: job_id.clone(),
            command: command.to_string(),
            lane: lane.to_string(),
            pty: pty_mode,
            pid: None,
            started: Instant::now(),
            done: false,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            last_output_at: Instant::now(),
            stdin_tx: Some(stdin_tx),
        }));

        self.insert_job(job_id.clone(), state.clone());

        #[cfg(unix)]
        if pty_mode {
            let shell = shell_override.unwrap_or_else(|| {
                std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".to_string())
            });
            let pty = crate::pty::spawn_unix_pty(&shell, command, &cwd, cols, rows, &extra_env)?;
            let pid = pty.child_pid;
            state.lock().unwrap().pid = Some(pid as u32);

            let mut reader = pty.master_read;
            let mut writer = pty.master_write;
            let st_read = state.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let chunk = String::from_utf8_lossy(&buf[..n]).to_string();
                            let mut g = st_read.lock().unwrap();
                            if g.stdout.len() < max_bytes {
                                g.stdout.push_str(&chunk);
                            }
                            g.last_output_at = Instant::now();
                        }
                    }
                }
                let mut status: libc::c_int = 0;
                unsafe { libc::waitpid(pid, &mut status, 0); }
                let code = if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { -1 };
                let mut g = st_read.lock().unwrap();
                g.done = true;
                g.exit_code = Some(code);
                g.stdin_tx = None;
            });

            tokio::spawn(async move {
                while let Some(input) = stdin_rx.recv().await {
                    if writer.write_all(input.as_bytes()).is_err() {
                        break;
                    }
                    let _ = writer.flush();
                }
            });
        } else {
            spawn_pipe_command(command, &cwd, shell_override, &extra_env, max_bytes, state.clone(), stdin_rx)?;
        }

        #[cfg(windows)]
        if pty_mode {
            let shell = shell_override.unwrap_or_else(|| "cmd.exe".to_string());
            let conpty = crate::pty::spawn_windows_conpty(&shell, command, &cwd, cols, rows)?;
            state.lock().unwrap().pid = Some(conpty.child_pid);
            let mut reader = conpty.master_read;
            let mut writer = conpty.master_write;
            let hpc = conpty.hpc;
            let ph_raw = conpty.process_handle as usize;

            // Process-waiter thread: wait for child exit, record exit code,
            // then call ClosePseudoConsole(hpc) so ConPTY flushes buffered output
            // and closes the write end of out_read (unblocking the reader with EOF).
            let st_wait = state.clone();
            std::thread::spawn(move || {
                unsafe {
                    let ph = ph_raw as windows_sys::Win32::Foundation::HANDLE;
                    windows_sys::Win32::System::Threading::WaitForSingleObject(ph, u32::MAX);
                    let mut code: u32 = 0;
                    windows_sys::Win32::System::Threading::GetExitCodeProcess(ph, &mut code);
                    windows_sys::Win32::Foundation::CloseHandle(ph);
                    {
                        let mut g = st_wait.lock().unwrap();
                        g.exit_code = Some(code as i32);
                        g.stdin_tx = None;
                    }
                    windows_sys::Win32::System::Console::ClosePseudoConsole(hpc);
                }
            });

            // Reader thread: drains all ConPTY output until EOF after ClosePseudoConsole.
            let st_read = state.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let chunk = String::from_utf8_lossy(&buf[..n]).to_string();
                            let mut g = st_read.lock().unwrap();
                            if g.stdout.len() < max_bytes {
                                g.stdout.push_str(&chunk);
                            }
                            g.last_output_at = Instant::now();
                        }
                    }
                }
                let mut g = st_read.lock().unwrap();
                g.done = true;
                g.stdin_tx = None;
            });
            tokio::spawn(async move {
                while let Some(input) = stdin_rx.recv().await {
                    if writer.write_all(input.as_bytes()).is_err() {
                        break;
                    }
                    let _ = writer.flush();
                }
            });
        } else {
            spawn_pipe_command(command, &cwd, shell_override, &extra_env, max_bytes, state.clone(), stdin_rx)?;
        }

        if background {
            let pid = state.lock().unwrap().pid;
            return Ok(json!({
                "job_id": job_id,
                "status": "running",
                "pty": pty_mode,
                "pid": pid
            })
            .to_string());
        }

        let deadline = Instant::now() + Duration::from_millis(yield_after_ms);
        loop {
            {
                let g = state.lock().unwrap();
                if g.done {
                    let elapsed = g.started.elapsed().as_millis();
                    let out = postprocess_output(&g.stdout, strip_ansi, compact, grep_pattern.as_deref(), tail_lines);
                    let err = postprocess_output(&g.stderr, strip_ansi, compact, grep_pattern.as_deref(), tail_lines);
                    let mut text = format!("[EXIT {} elapsed={}ms]\n{}", g.exit_code.unwrap_or(-1), elapsed, out);
                    if !err.is_empty() {
                        text.push_str("\n--- stderr ---\n");
                        text.push_str(&err);
                    }
                    return Ok(text);
                }
            }
            if Instant::now() >= deadline {
                let g = state.lock().unwrap();
                let out = if strip_ansi { strip_ansi_codes(&g.stdout) } else { g.stdout.clone() };
                return Ok(format!(
                    "[BACKGROUND promoted job_id={} elapsed={}ms pid={:?}]\n{}",
                    job_id,
                    g.started.elapsed().as_millis(),
                    g.pid,
                    out
                ));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn job_action(&self, args: &Value, lane: &str) -> Result<String, String> {
        let action = args.get("action").and_then(|v| v.as_str()).ok_or("action is required")?;
        match action {
            "list" => {
                let all_lanes = args.get("all_lanes").and_then(|v| v.as_bool()).unwrap_or(false);
                let map = self.jobs.lock().unwrap();
                let mut rows = Vec::new();
                for st in map.values() {
                    let g = st.lock().unwrap();
                    if !all_lanes && !lane.is_empty() && g.lane != lane {
                        continue;
                    }
                    rows.push(json!({
                        "job_id": g.id,
                        "command": g.command,
                        "pty": g.pty,
                        "pid": g.pid,
                        "done": g.done,
                        "exit_code": g.exit_code,
                        "elapsed_ms": g.started.elapsed().as_millis() as u64,
                        "stdout_bytes": g.stdout.len(),
                    }));
                }
                Ok(serde_json::to_string_pretty(&rows).unwrap())
            }
            "kill_pid" => {
                let pid = args.get("pid").and_then(|v| v.as_i64()).ok_or("pid is required")?;
                if pid <= 1 || pid as u32 == std::process::id() {
                    return Err(format!("Refusing to signal protected PID {}", pid));
                }
                #[cfg_attr(not(unix), allow(unused_variables))]
                let sig = args.get("signal").and_then(|v| v.as_str()).unwrap_or("SIGTERM");
                #[cfg(unix)]
                {
                    let signum = match sig.to_ascii_uppercase().as_str() {
                        "SIGKILL" | "KILL" | "9" => libc::SIGKILL,
                        "SIGINT" | "INT" | "2" => libc::SIGINT,
                        "SIGHUP" | "HUP" | "1" => libc::SIGHUP,
                        _ => libc::SIGTERM,
                    };
                    let rc = unsafe { libc::kill(pid as i32, signum) };
                    if rc != 0 {
                        return Err(format!("kill({}, {}) failed", pid, sig));
                    }
                    Ok(format!("Sent {} to PID {}", sig, pid))
                }
                #[cfg(not(unix))]
                {
                    let status = std::process::Command::new("taskkill")
                        .args(["/PID", &pid.to_string(), "/F"])
                        .status()
                        .map_err(|e| e.to_string())?;
                    Ok(format!("taskkill PID {} exited {}", pid, status))
                }
            }
            _ => {
                let job_id = args.get("job_id").and_then(|v| v.as_str()).ok_or("job_id is required")?;
                let st = self
                    .jobs
                    .lock()
                    .unwrap()
                    .get(job_id)
                    .cloned()
                    .ok_or_else(|| format!("Unknown job_id: {}", job_id))?;

                match action {
                    "input" => {
                        let input = args.get("input").and_then(|v| v.as_str()).ok_or("input is required")?;
                        let tx = st.lock().unwrap().stdin_tx.clone().ok_or("Job stdin closed")?;
                        tx.send(input.to_string()).map_err(|e| e.to_string())?;
                        Ok(format!("Sent {} bytes to {}", input.len(), job_id))
                    }
                    "output" | "wait" => {
                        let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                        let length = args.get("length").and_then(|v| v.as_u64()).map(|n| n as usize);
                        let strip_ansi = args.get("strip_ansi").and_then(|v| v.as_bool()).unwrap_or(false);
                        if action == "wait" {
                            let wait_ms = args.get("wait_ms").and_then(|v| v.as_u64()).unwrap_or(20000).clamp(50, 50000);
                            let dl = Instant::now() + Duration::from_millis(wait_ms);
                            while !st.lock().unwrap().done && Instant::now() < dl {
                                tokio::time::sleep(Duration::from_millis(30)).await;
                            }
                        }
                        let g = st.lock().unwrap();
                        let slice = if offset < g.stdout.len() { &g.stdout[offset..] } else { "" };
                        let mut out = if strip_ansi { strip_ansi_codes(slice) } else { slice.to_string() };
                        if let Some(lim) = length {
                            if out.len() > lim {
                                let mut cut = lim;
                                while cut > 0 && !out.is_char_boundary(cut) { cut -= 1; }
                                out.truncate(cut);
                            }
                        }
                        Ok(json!({
                            "job_id": g.id,
                            "done": g.done,
                            "exit_code": g.exit_code,
                            "offset": g.stdout.len(),
                            "output": out,
                            "stderr": g.stderr,
                        })
                        .to_string())
                    }
                    "interact" => {
                        let input = args.get("input").and_then(|v| v.as_str()).unwrap_or("");
                        let expect = args.get("expect").and_then(|v| v.as_str());
                        let expect_re = match expect {
                            Some(pat) if !pat.is_empty() => Some(Regex::new(pat).map_err(|e| e.to_string())?),
                            _ => None,
                        };
                        let wait_ms = args.get("wait_ms").and_then(|v| v.as_u64()).unwrap_or(10000).clamp(50, 50000);
                        let idle_ms = args.get("idle_ms").and_then(|v| v.as_u64()).unwrap_or(250).clamp(50, 5000);
                        let is_pty = st.lock().unwrap().pty;
                        let strip_ansi = args.get("strip_ansi").and_then(|v| v.as_bool()).unwrap_or(is_pty);

                        let base_offset = st.lock().unwrap().stdout.len();
                        if !input.is_empty() {
                            let tx = st.lock().unwrap().stdin_tx.clone().ok_or("Job stdin closed")?;
                            tx.send(input.to_string()).map_err(|e| e.to_string())?;
                        }

                        let dl = Instant::now() + Duration::from_millis(wait_ms);
                        let mut matched_expect = false;
                        let mut ready = false;
                        loop {
                            {
                                let g = st.lock().unwrap();
                                let delta_raw = if base_offset <= g.stdout.len() { &g.stdout[base_offset..] } else { "" };
                                let delta = if strip_ansi { strip_ansi_codes(delta_raw) } else { delta_raw.to_string() };
                                if let Some(ref re) = expect_re {
                                    if re.is_match(&delta) {
                                        matched_expect = true;
                                        ready = true;
                                        break;
                                    }
                                } else if !delta.is_empty() && g.last_output_at.elapsed() >= Duration::from_millis(idle_ms) {
                                    ready = true;
                                    break;
                                }
                                if g.done {
                                    ready = true;
                                    break;
                                }
                            }
                            if Instant::now() >= dl {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }

                        let g = st.lock().unwrap();
                        let delta_raw = if base_offset <= g.stdout.len() { &g.stdout[base_offset..] } else { "" };
                        let delta = if strip_ansi { strip_ansi_codes(delta_raw) } else { delta_raw.to_string() };
                        Ok(json!({
                            "job_id": g.id,
                            "done": g.done,
                            "exit_code": g.exit_code,
                            "ready": ready,
                            "matchedExpect": matched_expect,
                            "offset": g.stdout.len(),
                            "output": delta,
                        })
                        .to_string())
                    }
                    "kill" => {
                        let pid = st.lock().unwrap().pid;
                        if let Some(p) = pid {
                            #[cfg(unix)]
                            unsafe { libc::kill(p as i32, libc::SIGTERM); }
                            #[cfg(not(unix))]
                            let _ = std::process::Command::new("taskkill").args(["/PID", &p.to_string(), "/T", "/F"]).status();
                        }
                        st.lock().unwrap().stdin_tx = None;
                        Ok(format!("Terminated job {} (pid={:?})", job_id, pid))
                    }
                    _ => Err(format!("Unsupported turbo_job action: {}", action)),
                }
            }
        }
    }
}

fn spawn_pipe_command(
    command: &str,
    cwd: &Path,
    shell_override: Option<String>,
    extra_env: &[(String, String)],
    max_bytes: usize,
    state: Arc<Mutex<JobState>>,
    mut stdin_rx: tokio::sync::mpsc::UnboundedReceiver<String>,
) -> Result<(), String> {
    let mut cmd = if cfg!(windows) {
        let is_default = shell_override.is_none();
        let sh = shell_override.unwrap_or_else(|| "cmd.exe".to_string());
        let mut c = Command::new(&sh);
        if is_default || sh.to_ascii_lowercase().ends_with("cmd.exe") || sh.eq_ignore_ascii_case("cmd") {
            c.arg("/D").arg("/C").arg(format!("chcp 65001 >nul & {}", command));
        } else {
            c.arg("/C").arg(command);
        }
        c
    } else {
        let sh = shell_override.unwrap_or_else(|| "/bin/sh".to_string());
        let mut c = Command::new(sh);
        c.arg("-c").arg(command);
        c
    };
    cmd.current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().map_err(|e| format!("Failed spawning command: {}", e))?;
    state.lock().unwrap().pid = child.id();

    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();

    tokio::spawn(async move {
        if let Some(ref mut w) = stdin {
            while let Some(data) = stdin_rx.recv().await {
                if w.write_all(data.as_bytes()).await.is_err() {
                    break;
                }
                let _ = w.flush().await;
            }
        }
    });

    let st_out = state.clone();
    tokio::spawn(async move {
        if let Some(ref mut r) = stdout {
            let mut buf = [0u8; 4096];
            loop {
                match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let s = String::from_utf8_lossy(&buf[..n]);
                        let mut g = st_out.lock().unwrap();
                        if g.stdout.len() < max_bytes {
                            g.stdout.push_str(&s);
                        }
                        g.last_output_at = Instant::now();
                    }
                }
            }
        }
    });

    let st_err = state.clone();
    tokio::spawn(async move {
        if let Some(ref mut r) = stderr {
            let mut buf = [0u8; 4096];
            loop {
                match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let s = String::from_utf8_lossy(&buf[..n]);
                        let mut g = st_err.lock().unwrap();
                        if g.stderr.len() < max_bytes {
                            g.stderr.push_str(&s);
                        }
                        g.last_output_at = Instant::now();
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        let code = child.wait().await.ok().and_then(|s| s.code()).unwrap_or(-1);
        let mut g = state.lock().unwrap();
        g.done = true;
        g.exit_code = Some(code);
        g.stdin_tx = None;
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compactor_collapses_cr_progress_and_applies_grep_tail() {
        let raw = "Downloading 10%\rDownloading 50%\rDownloading 100%\n\n\n\nWARN: slow\nERROR: failed\nERROR: retry\n";
        let c = postprocess_output(raw, true, true, None, None);
        assert!(c.contains("Downloading 100%"));
        assert!(!c.contains("Downloading 10%"));
        assert!(!c.contains("\n\n\n"));

        let g = postprocess_output(raw, true, true, Some("^ERROR:"), Some(1));
        assert!(g.contains("[... omitted 1 lines ...]"));
        assert!(g.contains("ERROR: retry"));
    }

    #[tokio::test]
    async fn warm_shell_executes_fast_and_preserves_exit_code() {
        let mgr = JobManager::new();
        let policy = Policy::new(false, false, vec![], vec![]);
        let cwd = std::env::temp_dir();

        // First call spawns warm shell; second call reuses it in < 50ms
        let r1 = mgr
            .exec(&json!({ "command": "echo hello_warm", "warm": true }), &cwd, "test-lane", &policy)
            .await
            .expect("warm call 1");
        assert!(
            r1.contains("[EXIT 0") && r1.contains("warm=true") && r1.contains("hello_warm"),
            "unexpected r1: {}",
            r1
        );

        let fail_cmd = if cfg!(windows) {
            "echo second_call && cmd /c exit 1"
        } else {
            "echo second_call && false"
        };
        let r2 = mgr
            .exec(&json!({ "command": fail_cmd, "warm": true }), &cwd, "test-lane", &policy)
            .await
            .expect("warm call 2");
        assert!(
            r2.contains("[EXIT 1") && r2.contains("warm=true") && r2.contains("second_call"),
            "unexpected r2: {}",
            r2
        );
    }
}
