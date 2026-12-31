pub mod await_tool;
pub mod checkpoint;
pub mod exec;
pub mod fs;
pub mod git;
pub mod gui;
pub mod media;
pub mod mem;
pub mod script;
pub mod sysinfo;
pub mod system_extra;

use crate::config::HistoryStore;
use crate::index::WorkspaceIndex;
use crate::policy::Policy;
use crate::protocol::mcp_text_result;
use checkpoint::{collect_mutated_paths, CheckpointManager};
use exec::JobManager;
use futures_util::future::join_all;
use regex::Regex;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Instant;

const READ_ONLY_BATCH_TOOLS: &[&str] = &[
    "turbo_tree",
    "turbo_read_files",
    "turbo_locate",
    "turbo_symbol",
    "turbo_search",
    "turbo_git",
    "turbo_sysinfo",
    "turbo_screenshot",
    "turbo_annotate",
];

pub struct ToolEngine {
    pub cwd: RwLock<PathBuf>,
    pub policy: RwLock<Policy>,
    pub index: Arc<WorkspaceIndex>,
    pub jobs: JobManager,
    pub history: Arc<HistoryStore>,
    pub checkpoints: CheckpointManager,
}

impl ToolEngine {
    pub fn new(cwd: PathBuf, policy: Policy, index: Arc<WorkspaceIndex>, history: Arc<HistoryStore>) -> Self {
        Self {
            cwd: RwLock::new(cwd),
            policy: RwLock::new(policy),
            index,
            jobs: JobManager::new(),
            history,
            checkpoints: CheckpointManager::new(),
        }
    }

    pub fn current_cwd(&self) -> PathBuf {
        self.cwd.read().unwrap().clone()
    }

    pub fn current_policy(&self) -> Policy {
        self.policy.read().unwrap().clone()
    }

    pub fn manifest(&self) -> Vec<Value> {
        let ro = json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false });
        let wr = json!({ "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false });
        let wr_idem = json!({ "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false });
        let open_wr = json!({ "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true });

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
            }), &ro),
            tool_def("turbo_read_files", "Zero-hop parallel multi-file & HTTP(S) URL reader with Content-Hash Delta Read (since_hash -> UNCHANGED or unified diff), AST outline mode (mode='outline'), zero-copy @mem handle storage (store_as_handle=true), line slicing, O(1) tail reading, inline images, and native zero-dep Office/PDF extraction.", json!({
                "type": "object",
                "required": ["paths"],
                "properties": {
                    "paths": { "type": "array", "description": "Local file paths, slice/delta/outline objects ({path, start_line, end_line, tail_lines, since_hash, delta, mode, outline, store_as_handle, sheet}), or http(s):// URLs" },
                    "mode": { "type": "string", "enum": ["full", "outline"], "description": "'outline' returns only structural signatures + line numbers (10-20x fewer tokens)" },
                    "store_as_handle": { "type": "boolean", "description": "Store full text in node RAM as @mem:<id> and return concise 16-line summary" },
                    "line_numbers": { "type": "boolean" },
                    "max_total_bytes": { "type": "integer" }
                }
            }), &ro),
            tool_def("turbo_write_file", "Create, overwrite, or append a local text file in-process.", json!({
                "type": "object",
                "required": ["path", "content"],
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" },
                    "append": { "type": "boolean" },
                    "create_dirs": { "type": "boolean" }
                }
            }), &wr_idem),
            tool_def("turbo_edit", "Atomic multi-hunk/multi-file exact search-and-replace editor with CRLF auto-compatibility, expected_replacements guard, fuzzy-match diagnostics, optional check='auto' syntax/compile verification, and rollback_on_error.", json!({
                "type": "object",
                "required": ["edits"],
                "properties": {
                    "edits": { "type": "array" },
                    "dry_run": { "type": "boolean" },
                    "check": { "type": "string", "enum": ["none", "auto"], "description": "Run 0ms-RTT local syntax/compile check (json/js/py/rs/go/ts) right after editing" },
                    "rollback_on_error": { "type": "boolean", "description": "Restore original files automatically if check='auto' fails" }
                }
            }), &wr),
            tool_def("turbo_patch_data", "Structured JSON / TOML / ENV / INI key-path patcher (set, delete, merge) without fragile whitespace matching.", json!({
                "type": "object",
                "required": ["path", "ops"],
                "properties": {
                    "path": { "type": "string" },
                    "format": { "type": "string", "enum": ["auto", "json", "toml", "env"] },
                    "ops": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["key"],
                            "properties": {
                                "op": { "type": "string", "enum": ["set", "delete", "merge"] },
                                "key": { "type": "string", "description": "Dot-separated path for JSON (e.g. a.b.c) or key name for TOML/ENV" },
                                "value": {}
                            }
                        }
                    }
                }
            }), &wr),
            tool_def("turbo_fs", "Fast native filesystem operations: mkdir, move, copy, delete, or stat.", json!({
                "type": "object",
                "required": ["op", "path"],
                "properties": {
                    "op": { "type": "string", "enum": ["mkdir", "move", "copy", "delete", "stat"] },
                    "path": { "type": "string" },
                    "dest": { "type": "string" },
                    "recursive": { "type": "boolean" }
                }
            }), &wr),
            tool_def("turbo_checkpoint", "Transactional file snapshot & instant atomic rollback (create, list, restore, delete, clear) with zero Git pollution.", json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["create", "list", "restore", "delete", "clear"] },
                    "checkpoint_id": { "type": "string" },
                    "label": { "type": "string" },
                    "paths": { "type": "array", "items": { "type": "string" } }
                }
            }), &wr),
            tool_def("turbo_locate", "Sub-millisecond fuzzy file path locator backed by live in-memory Rust index.", json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "max_results": { "type": "integer" }
                }
            }), &ro),
            tool_def("turbo_symbol", "Sub-millisecond code symbol definition lookup & direct source body reader (read_body: true) from live OS-watched Rust index.", json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "max_results": { "type": "integer" },
                    "read_body": { "type": "boolean", "description": "Extract full function/struct/class source body directly" },
                    "max_body_lines": { "type": "integer" }
                }
            }), &ro),
            tool_def("turbo_search", "Sub-millisecond Trigram inverted-index + ripgrep-accelerated text/regex search.", json!({
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string" },
                    "path": { "type": "string" },
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "regex": { "type": "boolean" },
                    "case_sensitive": { "type": "boolean" },
                    "use_index": { "type": "boolean", "description": "Use <1ms in-memory Trigram inverted index fast-path for literal workspace queries (default true)" },
                    "max_results": { "type": "integer" }
                }
            }), &ro),
            tool_def("turbo_exec", "Persistent warm-shell (< 2ms) or real interactive POSIX PTY / Windows ConPTY execution with UTF-8 Windows mode, smart output compactor, and auto-async promotion.", json!({
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": { "type": "string" },
                    "cwd": { "type": "string" },
                    "warm": { "type": "boolean", "description": "Use persistent warm shell pool for < 2ms execution (default true for non-PTY/non-background commands)" },
                    "stateful": { "type": "boolean", "description": "Preserve working directory & shell variables across warm calls on this lane (default false)" },
                    "compact": { "type": "boolean", "description": "Collapse progress-bar carriage returns and repeated blank lines" },
                    "grep_pattern": { "type": "string", "description": "Optional regex filter applied to command output lines" },
                    "tail_lines": { "type": "integer", "description": "Optional keep only last N lines of output" },
                    "pty": { "type": "boolean" },
                    "cols": { "type": "integer" },
                    "rows": { "type": "integer" },
                    "shell": { "type": "string" },
                    "strip_ansi": { "type": "boolean" },
                    "background": { "type": "boolean" },
                    "yield_after_ms": { "type": "integer" },
                    "store_as_handle": { "type": "boolean", "description": "Store full command output in node RAM as @mem:<id> and return 16-line summary" },
                    "env": { "type": "object" }
                }
            }), &open_wr),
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
            }), &wr),
            tool_def("turbo_git", "Read-only Git repository inspection (status, diff, log).", json!({
                "type": "object",
                "properties": {
                    "op": { "type": "string", "enum": ["status", "diff", "log"] },
                    "cwd": { "type": "string" },
                    "staged": { "type": "boolean" },
                    "path": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }), &ro),
            tool_def("turbo_sysinfo", "Instant sub-millisecond machine telemetry, zero-shell Linux /proc process inspector, and persistent rotating tool history.", json!({
                "type": "object",
                "properties": {
                    "include_processes": { "type": "boolean" },
                    "process_filter": { "type": "string" },
                    "process_limit": { "type": "integer" },
                    "include_history": { "type": "boolean" },
                    "history_limit": { "type": "integer" }
                }
            }), &ro),
            tool_def("turbo_clipboard", "Cross-platform desktop clipboard bridge (read, write, clear).", json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["read", "write", "clear"] },
                    "text": { "type": "string" }
                }
            }), &wr),
            tool_def("turbo_config", "Live runtime configuration inspector & hot-updater (get or set cwd, dlp, add_allow_dir, readonly lock) without restarting pcc.", json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["get", "set"] },
                    "cwd": { "type": "string" },
                    "dlp": { "type": "boolean" },
                    "readonly": { "type": "boolean" },
                    "add_allow_dir": { "type": "string" }
                }
            }), &wr),
            tool_def("turbo_screenshot", "Capture a desktop screenshot with optional Set-of-Mark (SoM) numbered UI overlay (annotate_ui: true), dirty-region diff cropping (diff_previous: true), and JPEG/WebP compression.", json!({
                "type": "object",
                "properties": {
                    "max_bytes": { "type": "integer" },
                    "annotate_ui": { "type": "boolean", "description": "Draw numbered Set-of-Mark bounding boxes on interactive UI elements for click_id" },
                    "diff_previous": { "type": "boolean", "description": "Return only the cropped dirty region changed since the previous screenshot (or SCREEN_UNCHANGED)" },
                    "format": { "type": "string", "enum": ["png", "jpeg", "webp"] },
                    "quality": { "type": "integer" },
                    "compress": { "type": "boolean" },
                    "max_elements": { "type": "integer" }
                }
            }), &ro),
            tool_def("turbo_annotate", "Render zero-focus click-through HUD annotations on the desktop.", json!({
                "type": "object",
                "properties": { "items": { "type": "array" }, "duration_ms": { "type": "integer" } }
            }), &ro),
            tool_def("turbo_gui", "Cross-platform desktop GUI control, Accessibility UI tree inspector, Set-of-Mark click_id targeting, and Windows UIA focus-free bg_invoke/bg_set_value.", json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["windows", "focus", "ui_tree", "click", "double_click", "right_click", "click_id", "double_click_id", "right_click_id", "bg_invoke", "bg_set_value", "move", "drag", "scroll", "type_text", "hotkey"] },
                    "id": { "type": "integer", "description": "SoM numbered element ID from turbo_screenshot(annotate_ui: true)" },
                    "name": { "type": "string", "description": "Control name for focus-free bg_invoke / bg_set_value" },
                    "title": { "type": "string" },
                    "x": { "type": "integer" },
                    "y": { "type": "integer" },
                    "to_x": { "type": "integer" },
                    "to_y": { "type": "integer" },
                    "delta": { "type": "integer" },
                    "text": { "type": "string" },
                    "keys": { "type": "string" },
                    "max_nodes": { "type": "integer" }
                }
            }), &wr),
            tool_def("turbo_file_transfer", "Streaming SHA-256 verified file transfer (stat, chunked download/upload, or Tailscale P2P direct AES-256-GCM p2p_listen/p2p_send).", json!({
                "type": "object",
                "required": ["action", "path"],
                "properties": {
                    "action": { "type": "string", "enum": ["stat", "download", "upload", "p2p_listen", "p2p_send"] },
                    "path": { "type": "string" },
                    "offset": { "type": "integer" },
                    "length": { "type": "integer" },
                    "data_base64": { "type": "string" },
                    "sha256": { "type": "string" },
                    "append": { "type": "boolean" },
                    "peer_addr": { "type": "string" },
                    "key_hex": { "type": "string" },
                    "token": { "type": "string" },
                    "timeout_secs": { "type": "integer" },
                    "advertise_ip": { "type": "string" }
                }
            }), &open_wr),
            tool_def("turbo_read_batch", "Execute up to 32 strictly READ-ONLY local tool calls concurrently in ONE MCP round-trip.", json!({
                "type": "object",
                "required": ["calls"],
                "properties": { "calls": { "type": "array" } }
            }), &ro),
            tool_def("turbo_batch", "Execute up to 32 local tool calls in ONE MCP round-trip (parallel by default, or sequential pipeline with sequential=true, ${steps[i].trim} variable passing, and checkpoint=true / rollback_on_error=true atomic file rollback in ONE approval).", json!({
                "type": "object",
                "required": ["calls"],
                "properties": {
                    "calls": { "type": "array" },
                    "sequential": { "type": "boolean", "description": "Run calls strictly in order as a pipeline instead of in parallel (default false). Supports ${steps[i].text}, ${steps[i].trim}, ${steps[i].first_line}, ${steps[i].last_line}, ${steps[i].json.key}." },
                    "stop_on_error": { "type": "boolean", "description": "When sequential=true, abort remaining calls on first failure (default true)" },
                    "continue_on_error": { "type": "boolean", "description": "Alias for stop_on_error=false" },
                    "checkpoint": { "type": "boolean", "description": "Snapshot all target files before running and return checkpointId for instant rollback" },
                    "rollback_on_error": { "type": "boolean", "description": "Auto-enable checkpoint and atomically restore all files if any step fails" }
                }
            }), &wr),
            tool_def("turbo_script", "Run a local sandboxed Rhai micro-script on the node at 0ms RTT (supports loops, if/else, exec/exec_in, read/write/edit/exists/grep, mem_put/mem_get/mem_grep, log) to collapse 10+ cloud round-trips into ONE call.", json!({
                "type": "object",
                "required": ["code"],
                "properties": {
                    "code": { "type": "string", "description": "Rhai script source code" },
                    "cwd": { "type": "string" },
                    "max_ops": { "type": "integer", "description": "Safety operation cap (default 100000, max 500000)" }
                }
            }), &open_wr),
            tool_def("turbo_mem", "Node-side zero-copy RAM handle pool (@mem:<id>, 32 MiB LRU) for inspecting, grepping, and slicing large logs/files/outputs without flooding LLM context.", json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["list", "put", "summary", "slice", "grep", "delete", "clear"] },
                    "handle": { "type": "string", "description": "Memory handle ID (e.g. '@mem:a1b2c3d4')" },
                    "text": { "type": "string" },
                    "label": { "type": "string" },
                    "start_line": { "type": "integer" },
                    "end_line": { "type": "integer" },
                    "pattern": { "type": "string" },
                    "max_matches": { "type": "integer" }
                }
            }), &wr),
            tool_def("turbo_await", "Zero-polling local event waiter: blocks on the node until a TCP port opens, a file/regex appears, a background job matches/exits, or a shell check succeeds — waking the LLM only once.", json!({
                "type": "object",
                "required": ["kind"],
                "properties": {
                    "kind": { "type": "string", "enum": ["port", "file", "job", "exec_until"] },
                    "host": { "type": "string" },
                    "port": { "type": "integer" },
                    "path": { "type": "string" },
                    "wait_change": { "type": "boolean" },
                    "job_id": { "type": "string" },
                    "command": { "type": "string" },
                    "cwd": { "type": "string" },
                    "pattern": { "type": "string" },
                    "tail_lines": { "type": "integer" },
                    "timeout_ms": { "type": "integer" },
                    "interval_ms": { "type": "integer" }
                }
            }), &open_wr),
            tool_def("turbo_gui_chain", "Zero-screenshot accessibility GUI action chain (focus, wait_ui, click_text, click_id, click, type_text, hotkey, sleep, assert_ui) in ONE round-trip; auto-attaches a SoM annotated JPEG only on failure or screenshot_on_end=true.", json!({
                "type": "object",
                "required": ["steps"],
                "properties": {
                    "steps": { "type": "array", "items": { "type": "object" } },
                    "screenshot_on_fail": { "type": "boolean" },
                    "screenshot_on_end": { "type": "boolean" }
                }
            }), &wr),
        ]
    }

    pub async fn call(self: &Arc<Self>, name: &str, args: &Value, lane: &str) -> Value {
        let policy = self.current_policy();
        if let Err(e) = policy.check_tool(name) {
            return mcp_text_result(e, true);
        }

        match name {
            "turbo_read_batch" => self.run_batch(args, lane, true).await,
            "turbo_batch" => self.run_batch(args, lane, false).await,
            _ => self.call_single(name, args, lane).await,
        }
    }

    async fn call_single(self: &Arc<Self>, name: &str, args: &Value, lane: &str) -> Value {
        let policy = self.current_policy();
        let cwd = self.current_cwd();
        if let Err(e) = policy.check_tool(name) {
            return mcp_text_result(e, true);
        }
        let res: Result<Value, String> = match name {
            "turbo_tree" => fs::turbo_tree(args, &cwd, &policy).map(|t| mcp_text_result(policy.redact(&t), false)),
            "turbo_read_files" => fs::turbo_read_files(args, &cwd, &policy).await.map(|mut v| {
                if let Some(arr) = v.get_mut("content").and_then(|c| c.as_array_mut()) {
                    for b in arr {
                        if b.get("type").and_then(|t| t.as_str()) == Some("text") {
                            if let Some(s) = b.get("text").and_then(|t| t.as_str()) {
                                b["text"] = Value::String(policy.redact(s));
                            }
                        }
                    }
                }
                v
            }),
            "turbo_write_file" => fs::turbo_write_file(args, &cwd, &policy).map(|t| mcp_text_result(t, false)),
            "turbo_edit" => fs::turbo_edit(args, &cwd, &policy).map(|t| mcp_text_result(t, false)),
            "turbo_patch_data" => system_extra::turbo_patch_data(args, &cwd, &policy).map(|t| mcp_text_result(t, false)),
            "turbo_fs" => fs::turbo_fs(args, &cwd, &policy).map(|t| mcp_text_result(t, false)),
            "turbo_checkpoint" => self.run_checkpoint(args, &cwd, &policy).map(|v| mcp_text_result(v.to_string(), false)),
            "turbo_locate" => fs::turbo_locate(args, &self.index).map(|t| mcp_text_result(t, false)),
            "turbo_symbol" => fs::turbo_symbol(args, &self.index).map(|t| mcp_text_result(t, false)),
            "turbo_search" => fs::turbo_search(args, &cwd, &policy, &self.index).map(|t| mcp_text_result(policy.redact(&t), false)),
            "turbo_exec" => self.jobs.exec(args, &cwd, lane, &policy).await.map(|t| {
                let redacted = policy.redact(&t);
                if args.get("store_as_handle").and_then(|v| v.as_bool()).unwrap_or(false) {
                    let label = args.get("command").and_then(|v| v.as_str()).unwrap_or("exec");
                    let (_h, summary) = mem::put(label, redacted);
                    mcp_text_result(summary, false)
                } else {
                    mcp_text_result(redacted, false)
                }
            }),
            "turbo_job" => self.jobs.job_action(args, lane).await.map(|t| mcp_text_result(policy.redact(&t), false)),
            "turbo_git" => git::turbo_git(args, &cwd, &policy).map(|t| mcp_text_result(policy.redact(&t), false)),
            "turbo_sysinfo" => sysinfo::turbo_sysinfo(args, &cwd, &self.index, &self.history).map(|t| mcp_text_result(policy.redact(&t), false)),
            "turbo_clipboard" => {
                let act = args.get("action").and_then(|v| v.as_str()).unwrap_or("read");
                if act != "read" && policy.readonly {
                    Err("Blocked by local policy: clipboard write denied in READONLY mode".into())
                } else {
                    system_extra::turbo_clipboard(args).map(|t| mcp_text_result(policy.redact(&t), false))
                }
            }
            "turbo_config" => system_extra::turbo_config(args, &self.cwd, &self.policy, &self.index)
                .map(|t| mcp_text_result(t, false)),
            "turbo_screenshot" => media::turbo_screenshot(args),
            "turbo_annotate" => media::turbo_annotate(args).map(|t| mcp_text_result(t, false)),
            "turbo_gui" => gui::turbo_gui(args).map(|t| mcp_text_result(policy.redact(&t), false)),
            "turbo_gui_chain" => gui::turbo_gui_chain(args),
            "turbo_script" => script::turbo_script(args, &cwd, &policy).await.map(|t| mcp_text_result(policy.redact(&t), false)),
            "turbo_mem" => mem::turbo_mem(args).map(|t| mcp_text_result(policy.redact(&t), false)),
            "turbo_await" => await_tool::turbo_await(args, &cwd, lane, &policy, &self.jobs).await.map(|t| mcp_text_result(policy.redact(&t), false)),
            "turbo_file_transfer" => media::turbo_file_transfer(args, &cwd, &policy).await.map(|t| mcp_text_result(t, false)),
            _ => Err(format!("Unknown tool: {}", name)),
        };

        match res {
            Ok(v) => v,
            Err(e) => mcp_text_result(policy.redact(&e), true),
        }
    }

    fn run_checkpoint(&self, args: &Value, cwd: &std::path::Path, policy: &Policy) -> Result<Value, String> {
        let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("list");
        match action {
            "list" => Ok(self.checkpoints.list()),
            "create" => {
                let label = args.get("label").and_then(|v| v.as_str()).unwrap_or("manual");
                let raw_paths = args
                    .get("paths")
                    .and_then(|v| v.as_array())
                    .ok_or("paths array is required for checkpoint create")?;
                let paths: Vec<PathBuf> = raw_paths
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| {
                        let pb = PathBuf::from(s);
                        if pb.is_absolute() { pb } else { cwd.join(pb) }
                    })
                    .collect();
                self.checkpoints.create(label, &paths, policy)
            }
            "restore" => {
                let id = args
                    .get("checkpoint_id")
                    .and_then(|v| v.as_str())
                    .ok_or("checkpoint_id is required for restore")?;
                self.checkpoints.restore(id, policy)
            }
            "delete" => {
                let id = args
                    .get("checkpoint_id")
                    .and_then(|v| v.as_str())
                    .ok_or("checkpoint_id is required for delete")?;
                self.checkpoints.delete(id)
            }
            "clear" => Ok(self.checkpoints.clear()),
            _ => Err(format!("Unsupported checkpoint action: {}", action)),
        }
    }

    async fn run_batch(self: &Arc<Self>, args: &Value, lane: &str, read_only: bool) -> Value {
        let batch_t0 = Instant::now();
        let Some(calls) = args.get("calls").and_then(|v| v.as_array()) else {
            return mcp_text_result("calls array is required".to_string(), true);
        };
        if calls.is_empty() {
            return mcp_text_result("calls must be a non-empty array".to_string(), true);
        }
        let sequential = !read_only
            && args
                .get("sequential")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let stop_on_error = if let Some(b) = args.get("stop_on_error").and_then(|v| v.as_bool()) {
            b
        } else if let Some(c) = args.get("continue_on_error").and_then(|v| v.as_bool()) {
            !c
        } else {
            sequential
        };
        let rollback_on_error = !read_only
            && args
                .get("rollback_on_error")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let want_checkpoint = rollback_on_error
            || (!read_only
                && args
                    .get("checkpoint")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false));

        let items: Vec<(usize, String, Value)> = calls
            .iter()
            .take(32)
            .enumerate()
            .map(|(idx, c)| {
                let tool = c
                    .get("tool")
                    .or_else(|| c.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let call_args = c.get("arguments").cloned().unwrap_or_else(|| json!({}));
                (idx, tool, call_args)
            })
            .collect();

        let mut checkpoint_id: Option<String> = None;
        if want_checkpoint {
            let cwd = self.current_cwd();
            let policy = self.current_policy();
            let target_paths = collect_mutated_paths(&items, &cwd);
            if !target_paths.is_empty() {
                if let Ok(cp) = self.checkpoints.create("turbo_batch", &target_paths, &policy) {
                    checkpoint_id = cp
                        .get("checkpointId")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                }
            }
        }

        let total = items.len();
        let mut results_json: Vec<Value> = Vec::with_capacity(total);
        let mut step_texts: Vec<String> = Vec::with_capacity(total);
        let mut outputs: Vec<String> = Vec::with_capacity(total);
        let mut forwarded_images: Vec<Value> = Vec::new();
        let mut stopped_early = false;
        let mut skipped_count: usize = 0;

        if sequential {
            let mut failed_idx: Option<usize> = None;
            for (idx, tool, call_args) in items {
                if let Some(fail_at) = failed_idx {
                    skipped_count += 1;
                    let msg = format!("Skipped due to earlier failure at step #{}", fail_at);
                    outputs.push(format!("[#{} {} SKIPPED 0ms]\n{}", idx, tool, msg));
                    results_json.push(json!({
                        "index": idx,
                        "tool": tool,
                        "ok": false,
                        "skipped": true,
                        "elapsedMs": 0,
                        "error": msg
                    }));
                    step_texts.push(String::new());
                    continue;
                }
                let resolved_args = interpolate_step_vars(&call_args, &step_texts);
                let (summary, item_json, imgs, ok, raw_text) =
                    self.exec_batch_item(idx, &tool, &resolved_args, lane, read_only).await;
                outputs.push(summary);
                results_json.push(item_json);
                forwarded_images.extend(imgs);
                step_texts.push(raw_text);
                if !ok && stop_on_error {
                    stopped_early = true;
                    failed_idx = Some(idx);
                }
            }
        } else {
            let mut futs = Vec::with_capacity(total);
            for (idx, tool, call_args) in items {
                let engine = self.clone();
                let lane_str = lane.to_string();
                futs.push(async move {
                    engine
                        .exec_batch_item(idx, &tool, &call_args, &lane_str, read_only)
                        .await
                });
            }
            for (summary, item_json, imgs, _ok, _raw) in join_all(futs).await {
                outputs.push(summary);
                results_json.push(item_json);
                forwarded_images.extend(imgs);
            }
        }

        let ok_count = results_json
            .iter()
            .filter(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false))
            .count();
        let error_count = total.saturating_sub(ok_count);

        let mut rolled_back = false;
        if rollback_on_error && error_count > 0 {
            if let Some(ref cid) = checkpoint_id {
                let policy = self.current_policy();
                if self.checkpoints.restore(cid, &policy).is_ok() {
                    rolled_back = true;
                    outputs.push(format!("[AUTO-ROLLBACK] Restored checkpoint {}", cid));
                }
            }
        }

        let mut content = vec![json!({ "type": "text", "text": outputs.join("\n\n") })];
        content.extend(forwarded_images);

        let mut sc = json!({
            "mode": if sequential { "sequential" } else { "parallel" },
            "count": total,
            "okCount": ok_count,
            "errorCount": error_count,
            "skippedCount": skipped_count,
            "stoppedEarly": stopped_early,
            "readOnly": read_only,
            "elapsedMs": batch_t0.elapsed().as_millis() as u64,
            "results": results_json
        });
        if let Some(cid) = checkpoint_id {
            sc["checkpointId"] = Value::String(cid);
            sc["rolledBack"] = Value::Bool(rolled_back);
        }

        json!({
            "content": content,
            "structuredContent": sc,
            "isError": ok_count == 0 && total > 0
        })
    }

    async fn exec_batch_item(
        self: &Arc<Self>,
        idx: usize,
        tool: &str,
        call_args: &Value,
        lane: &str,
        read_only: bool,
    ) -> (String, Value, Vec<Value>, bool, String) {
        let t0 = Instant::now();
        if tool.is_empty() || tool == "turbo_batch" || tool == "turbo_read_batch" {
            let err = "Invalid or nested batch tool";
            let summary = format!("[#{} {} ERROR 0ms]\n{}", idx, tool, err);
            return (
                summary,
                json!({ "index": idx, "tool": tool, "ok": false, "elapsedMs": 0, "error": err }),
                Vec::new(),
                false,
                String::new(),
            );
        }
        if read_only && !READ_ONLY_BATCH_TOOLS.contains(&tool) {
            let err = format!(
                "Blocked by turbo_read_batch: \"{}\" is not a read-only tool; use turbo_batch for mutating operations.",
                tool
            );
            let summary = format!("[#{} {} ERROR 0ms]\n{}", idx, tool, err);
            return (
                summary,
                json!({ "index": idx, "tool": tool, "ok": false, "elapsedMs": 0, "error": err }),
                Vec::new(),
                false,
                String::new(),
            );
        }

        let res = self.call_single(tool, call_args, lane).await;
        let elapsed = t0.elapsed().as_millis() as u64;
        let is_err = res.get("isError").and_then(|v| v.as_bool()).unwrap_or(false);
        let mut text = String::new();
        let mut imgs = Vec::new();
        if let Some(arr) = res.get("content").and_then(|v| v.as_array()) {
            for blk in arr {
                match blk.get("type").and_then(|t| t.as_str()) {
                    Some("text") => {
                        if let Some(s) = blk.get("text").and_then(|t| t.as_str()) {
                            if !text.is_empty() {
                                text.push('\n');
                            }
                            text.push_str(s);
                        }
                    }
                    Some("image") => {
                        if blk.get("data").is_some() && blk.get("mimeType").is_some() {
                            imgs.push(blk.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
        let summary = format!(
            "[#{} {} {} {}ms]\n{}",
            idx,
            tool,
            if is_err { "ERROR" } else { "OK" },
            elapsed,
            text
        );
        let item_json = if is_err {
            json!({ "index": idx, "tool": tool, "ok": false, "elapsedMs": elapsed, "error": text })
        } else {
            json!({ "index": idx, "tool": tool, "ok": true, "elapsedMs": elapsed, "text": text })
        };
        (summary, item_json, imgs, !is_err, text)
    }
}

fn interpolate_step_vars(val: &Value, steps: &[String]) -> Value {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"\$\{steps\[(\d+)\]\.(text|trim|first_line|last_line|json\.[A-Za-z0-9_.\-]+)\}").unwrap()
    });
    match val {
        Value::String(s) => {
            if !s.contains("${steps[") {
                return val.clone();
            }
            let replaced = re.replace_all(s, |caps: &regex::Captures| {
                let idx: usize = caps[1].parse().unwrap_or(usize::MAX);
                let Some(raw) = steps.get(idx) else {
                    return caps[0].to_string();
                };
                let expr = &caps[2];
                match expr {
                    "text" => raw.clone(),
                    "trim" => strip_exec_header(raw).trim().to_string(),
                    "first_line" => strip_exec_header(raw).lines().next().unwrap_or("").trim().to_string(),
                    "last_line" => strip_exec_header(raw).lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string(),
                    other => {
                        if let Some(jpath) = other.strip_prefix("json.") {
                            if let Ok(parsed) = serde_json::from_str::<Value>(strip_exec_header(raw).trim()) {
                                let mut cur = &parsed;
                                for seg in jpath.split('.') {
                                    match cur.get(seg) {
                                        Some(next) => cur = next,
                                        None => return caps[0].to_string(),
                                    }
                                }
                                return match cur {
                                    Value::String(st) => st.clone(),
                                    v => v.to_string(),
                                };
                            }
                        }
                        caps[0].to_string()
                    }
                }
            });
            Value::String(replaced.into_owned())
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|v| interpolate_step_vars(v, steps)).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), interpolate_step_vars(v, steps));
            }
            Value::Object(out)
        }
        _ => val.clone(),
    }
}

fn strip_exec_header(raw: &str) -> &str {
    if raw.starts_with("[EXIT ") {
        if let Some(pos) = raw.find('\n') {
            return &raw[pos + 1..];
        }
    }
    raw
}

fn tool_def(name: &str, description: &str, schema: Value, annotations: &Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": schema,
        "annotations": annotations
    })
}
