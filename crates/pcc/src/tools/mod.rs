pub mod exec;
pub mod fs;
pub mod git;
pub mod media;
pub mod sysinfo;

use crate::config::HistoryStore;
use crate::index::WorkspaceIndex;
use crate::policy::Policy;
use crate::protocol::mcp_text_result;
use exec::JobManager;
use futures_util::future::join_all;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

const READ_ONLY_BATCH_TOOLS: &[&str] = &[
    "turbo_tree",
    "turbo_read_files",
    "turbo_locate",
    "turbo_symbol",
    "turbo_search",
    "turbo_git",
    "turbo_sysinfo",
];

pub struct ToolEngine {
    pub cwd: PathBuf,
    pub policy: Policy,
    pub index: Arc<WorkspaceIndex>,
    pub jobs: JobManager,
    pub history: Arc<HistoryStore>,
}

impl ToolEngine {
    pub fn new(cwd: PathBuf, policy: Policy, index: Arc<WorkspaceIndex>, history: Arc<HistoryStore>) -> Self {
        Self {
            cwd,
            policy,
            index,
            jobs: JobManager::new(),
            history,
        }
    }

    pub fn manifest(&self) -> Vec<Value> {
        vec![
            tool_def("turbo_tree", "Ultra-fast parallel directory tree snapshot in one round-trip (Pure-Rust v2).", json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "max_depth": { "type": "integer" },
                    "max_entries": { "type": "integer" },
                    "include_hidden": { "type": "boolean" },
                    "sizes": { "type": "boolean" }
                }
            })),
            tool_def("turbo_read_files", "Zero-hop parallel multi-file reader with line slicing, O(1) negative-offset tail reading, inline images, and native zero-dep Office/PDF extraction.", json!({
                "type": "object",
                "required": ["paths"],
                "properties": {
                    "paths": { "type": "array" },
                    "line_numbers": { "type": "boolean" },
                    "max_total_bytes": { "type": "integer" }
                }
            })),
            tool_def("turbo_write_file", "Create, overwrite, or append a local text file in-process.", json!({
                "type": "object",
                "required": ["path", "content"],
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" },
                    "append": { "type": "boolean" },
                    "create_dirs": { "type": "boolean" }
                }
            })),
            tool_def("turbo_edit", "Atomic multi-hunk/multi-file exact search-and-replace editor with CRLF auto-compatibility, expected_replacements guard, and fuzzy-match diagnostics.", json!({
                "type": "object",
                "required": ["edits"],
                "properties": {
                    "edits": { "type": "array" },
                    "dry_run": { "type": "boolean" }
                }
            })),
            tool_def("turbo_fs", "Fast native filesystem operations: mkdir, move, copy, delete, or stat.", json!({
                "type": "object",
                "required": ["op", "path"],
                "properties": {
                    "op": { "type": "string", "enum": ["mkdir", "move", "copy", "delete", "stat"] },
                    "path": { "type": "string" },
                    "dest": { "type": "string" },
                    "recursive": { "type": "boolean" }
                }
            })),
            tool_def("turbo_locate", "Sub-millisecond fuzzy file path locator backed by live in-memory Rust index.", json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "max_results": { "type": "integer" }
                }
            })),
            tool_def("turbo_symbol", "Sub-millisecond code symbol definition lookup from live Rust index.", json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "max_results": { "type": "integer" }
                }
            })),
            tool_def("turbo_search", "Ripgrep-accelerated (with native Rust fallback) text/regex search.", json!({
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string" },
                    "path": { "type": "string" },
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "regex": { "type": "boolean" },
                    "case_sensitive": { "type": "boolean" },
                    "max_results": { "type": "integer" }
                }
            })),
            tool_def("turbo_exec", "Direct shell or real interactive POSIX PTY execution with smart auto-async promotion.", json!({
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": { "type": "string" },
                    "cwd": { "type": "string" },
                    "pty": { "type": "boolean" },
                    "cols": { "type": "integer" },
                    "rows": { "type": "integer" },
                    "shell": { "type": "string" },
                    "strip_ansi": { "type": "boolean" },
                    "background": { "type": "boolean" },
                    "yield_after_ms": { "type": "integer" },
                    "env": { "type": "object" }
                }
            })),
            tool_def("turbo_job", "Manage background & interactive PTY jobs (list, wait, output, input, interact, kill) or terminate OS processes by PID (kill_pid).", json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["list", "wait", "output", "input", "interact", "kill", "kill_pid"] },
                    "job_id": { "type": "string" },
                    "input": { "type": "string" },
                    "expect": { "type": "string" },
                    "idle_ms": { "type": "integer" },
                    "wait_ms": { "type": "integer" },
                    "offset": { "type": "integer" },
                    "length": { "type": "integer" },
                    "strip_ansi": { "type": "boolean" },
                    "pid": { "type": "integer" },
                    "signal": { "type": "string" },
                    "all_lanes": { "type": "boolean" }
                }
            })),
            tool_def("turbo_git", "Read-only Git repository inspection (status, diff, log).", json!({
                "type": "object",
                "properties": {
                    "op": { "type": "string", "enum": ["status", "diff", "log"] },
                    "cwd": { "type": "string" },
                    "staged": { "type": "boolean" },
                    "path": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            })),
            tool_def("turbo_sysinfo", "Instant sub-millisecond machine telemetry, zero-shell Linux /proc process inspector, and persistent rotating tool history.", json!({
                "type": "object",
                "properties": {
                    "include_processes": { "type": "boolean" },
                    "process_filter": { "type": "string" },
                    "process_limit": { "type": "integer" },
                    "include_history": { "type": "boolean" },
                    "history_limit": { "type": "integer" }
                }
            })),
            tool_def("turbo_screenshot", "Capture a desktop screenshot and return it as an inline PNG image block.", json!({
                "type": "object",
                "properties": { "max_bytes": { "type": "integer" } }
            })),
            tool_def("turbo_annotate", "Render zero-focus click-through HUD annotations on the desktop.", json!({
                "type": "object",
                "properties": { "items": { "type": "array" }, "duration_ms": { "type": "integer" } }
            })),
            tool_def("turbo_file_transfer", "Streaming SHA-256 verified file transfer (stat, chunked download, or upload).", json!({
                "type": "object",
                "required": ["action", "path"],
                "properties": {
                    "action": { "type": "string", "enum": ["stat", "download", "upload"] },
                    "path": { "type": "string" },
                    "offset": { "type": "integer" },
                    "length": { "type": "integer" },
                    "data_base64": { "type": "string" },
                    "sha256": { "type": "string" },
                    "append": { "type": "boolean" }
                }
            })),
            tool_def("turbo_read_batch", "Execute up to 32 strictly READ-ONLY local tool calls concurrently in ONE MCP round-trip.", json!({
                "type": "object",
                "required": ["calls"],
                "properties": { "calls": { "type": "array" } }
            })),
            tool_def("turbo_batch", "Execute up to 32 local tool calls concurrently in ONE MCP round-trip.", json!({
                "type": "object",
                "required": ["calls"],
                "properties": { "calls": { "type": "array" }, "continue_on_error": { "type": "boolean" } }
            })),
        ]
    }

    pub async fn call(self: &Arc<Self>, name: &str, args: &Value, lane: &str) -> Value {
        if let Err(e) = self.policy.check_tool(name) {
            return mcp_text_result(e, true);
        }

        match name {
            "turbo_read_batch" => self.run_batch(args, lane, true).await,
            "turbo_batch" => self.run_batch(args, lane, false).await,
            _ => self.call_single(name, args, lane).await,
        }
    }

    async fn call_single(self: &Arc<Self>, name: &str, args: &Value, lane: &str) -> Value {
        if let Err(e) = self.policy.check_tool(name) {
            return mcp_text_result(e, true);
        }
        let res: Result<Value, String> = match name {
            "turbo_tree" => fs::turbo_tree(args, &self.cwd, &self.policy).map(|t| mcp_text_result(self.policy.redact(&t), false)),
            "turbo_read_files" => fs::turbo_read_files(args, &self.cwd, &self.policy).map(|mut v| {
                if let Some(arr) = v.get_mut("content").and_then(|c| c.as_array_mut()) {
                    for b in arr {
                        if b.get("type").and_then(|t| t.as_str()) == Some("text") {
                            if let Some(s) = b.get("text").and_then(|t| t.as_str()) {
                                b["text"] = Value::String(self.policy.redact(s));
                            }
                        }
                    }
                }
                v
            }),
            "turbo_write_file" => fs::turbo_write_file(args, &self.cwd, &self.policy).map(|t| mcp_text_result(t, false)),
            "turbo_edit" => fs::turbo_edit(args, &self.cwd, &self.policy).map(|t| mcp_text_result(t, false)),
            "turbo_fs" => fs::turbo_fs(args, &self.cwd, &self.policy).map(|t| mcp_text_result(t, false)),
            "turbo_locate" => fs::turbo_locate(args, &self.index).map(|t| mcp_text_result(t, false)),
            "turbo_symbol" => fs::turbo_symbol(args, &self.index).map(|t| mcp_text_result(t, false)),
            "turbo_search" => fs::turbo_search(args, &self.cwd, &self.policy).map(|t| mcp_text_result(self.policy.redact(&t), false)),
            "turbo_exec" => self.jobs.exec(args, &self.cwd, lane, &self.policy).await.map(|t| mcp_text_result(self.policy.redact(&t), false)),
            "turbo_job" => self.jobs.job_action(args, lane).await.map(|t| mcp_text_result(self.policy.redact(&t), false)),
            "turbo_git" => git::turbo_git(args, &self.cwd, &self.policy).map(|t| mcp_text_result(self.policy.redact(&t), false)),
            "turbo_sysinfo" => sysinfo::turbo_sysinfo(args, &self.cwd, &self.index, &self.history).map(|t| mcp_text_result(self.policy.redact(&t), false)),
            "turbo_screenshot" => media::turbo_screenshot(args),
            "turbo_annotate" => media::turbo_annotate(args).map(|t| mcp_text_result(t, false)),
            "turbo_file_transfer" => media::turbo_file_transfer(args, &self.cwd, &self.policy).map(|t| mcp_text_result(t, false)),
            _ => Err(format!("Unknown tool: {}", name)),
        };

        match res {
            Ok(v) => v,
            Err(e) => mcp_text_result(self.policy.redact(&e), true),
        }
    }

    async fn run_batch(self: &Arc<Self>, args: &Value, lane: &str, read_only: bool) -> Value {
        let Some(calls) = args.get("calls").and_then(|v| v.as_array()) else {
            return mcp_text_result("calls array is required".to_string(), true);
        };
        let mut futs = Vec::new();
        for (idx, c) in calls.iter().take(32).enumerate() {
            let engine = self.clone();
            let tool = c.get("tool").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let call_args = c.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let lane_str = lane.to_string();
            futs.push(async move {
                let t0 = Instant::now();
                if read_only && !READ_ONLY_BATCH_TOOLS.contains(&tool.as_str()) {
                    return format!("[#{} {} ERROR {}ms]\nTool not allowed in turbo_read_batch", idx, tool, t0.elapsed().as_millis());
                }
                let res = engine.call_single(&tool, &call_args, &lane_str).await;
                let is_err = res.get("isError").and_then(|v| v.as_bool()).unwrap_or(false);
                let text = res
                    .get("content")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|b| b.get("text"))
                    .and_then(|t| t.as_str())
                    .unwrap_or("");
                format!(
                    "[#{} {} {} {}ms]\n{}",
                    idx,
                    tool,
                    if is_err { "ERROR" } else { "OK" },
                    t0.elapsed().as_millis(),
                    text
                )
            });
        }
        let outputs = join_all(futs).await;
        mcp_text_result(outputs.join("\n\n"), false)
    }
}

fn tool_def(name: &str, description: &str, schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": schema
    })
}
