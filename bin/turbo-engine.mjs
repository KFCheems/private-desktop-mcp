import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import net from "node:net";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { execFile, spawn, spawnSync } from "node:child_process";
import { runPool, isCallPermittedUnderReadOnlyLock } from "../core/mcp-hub.mjs";
import { isPathInside, isProtectedException } from "./policy.mjs";
import { createWorkspaceIndex, searchWithNativeRust, findNativeBinary } from "./workspace-index.mjs";
import { DOCUMENT_EXTS, readTailLines, extractDocumentText } from "./doc-reader.mjs";
import { findClosestMatch } from "./fuzzy-diff.mjs";

// eslint-disable-next-line no-control-regex
const ANSI_RE = /(?:\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_])/g;
function stripAnsiCodes(s) {
  return String(s || "").replace(ANSI_RE, "");
}

async function listSystemProcesses({ platform = process.platform, filter = "", limit = 25 } = {}) {
  const maxItems = Math.min(100, Math.max(1, Number(limit) || 25));
  const q = String(filter || "").trim().toLowerCase();
  if (platform === "linux") {
    try {
      const entries = await fsp.readdir("/proc");
      const pids = entries.filter((e) => /^\d+$/.test(e));
      const procs = [];
      await runPool(pids, 32, async (pidStr) => {
        try {
          const [statusRaw, cmdRaw] = await Promise.all([
            fsp.readFile(`/proc/${pidStr}/status`, "utf8").catch(() => ""),
            fsp.readFile(`/proc/${pidStr}/cmdline`, "utf8").catch(() => "")
          ]);
          if (!statusRaw) return;
          const name = (/^Name:\s*(.+)$/m.exec(statusRaw)?.[1] || "").trim();
          const ppid = Number(/^PPid:\s*(\d+)/m.exec(statusRaw)?.[1] || 0);
          const state = (/^State:\s*(\S+)/m.exec(statusRaw)?.[1] || "").trim();
          const rssKb = Number(/^VmRSS:\s*(\d+)/m.exec(statusRaw)?.[1] || 0);
          const threads = Number(/^Threads:\s*(\d+)/m.exec(statusRaw)?.[1] || 1);
          const cmdline = cmdRaw.replace(/\0+/g, " ").trim() || name;
          if (q && !name.toLowerCase().includes(q) && !cmdline.toLowerCase().includes(q) && pidStr !== q) return;
          procs.push({ pid: Number(pidStr), ppid, name, state, threads, rssMB: Math.round((rssKb / 1024) * 10) / 10, command: cmdline.slice(0, 240) });
        } catch {}
      });
      procs.sort((a, b) => b.rssMB - a.rssMB || a.pid - b.pid);
      return { engine: "procfs", totalMatched: procs.length, processes: procs.slice(0, maxItems) };
    } catch {}
  }
  if (platform !== "win32") {
    const r = spawnSync("ps", ["-axo", "pid=,ppid=,pcpu=,rss=,comm=,args="], { encoding: "utf8", timeout: 3000, maxBuffer: 2 * 1024 * 1024 });
    if (!r.error && r.status === 0) {
      const procs = [];
      for (const line of String(r.stdout || "").split(/\r?\n/)) {
        const m = /^\s*(\d+)\s+(\d+)\s+([\d.]+)\s+(\d+)\s+(\S+)\s*(.*)$/.exec(line);
        if (!m) continue;
        const pid = Number(m[1]), ppid = Number(m[2]), cpuPct = Number(m[3]), rssMB = Math.round((Number(m[4]) / 1024) * 10) / 10, name = m[5], command = (m[6] || m[5]).trim().slice(0, 240);
        if (q && !name.toLowerCase().includes(q) && !command.toLowerCase().includes(q) && String(pid) !== q) continue;
        procs.push({ pid, ppid, name, cpuPct, rssMB, command });
      }
      procs.sort((a, b) => b.rssMB - a.rssMB || b.cpuPct - a.cpuPct);
      return { engine: "ps", totalMatched: procs.length, processes: procs.slice(0, maxItems) };
    }
  } else {
    const r = spawnSync("tasklist", ["/FO", "CSV", "/NH"], { encoding: "utf8", timeout: 3000, windowsHide: true });
    if (!r.error && r.status === 0) {
      const procs = [];
      for (const line of String(r.stdout || "").split(/\r?\n/)) {
        const parts = line.split('","').map((s) => s.replace(/^"|"$/g, ""));
        if (parts.length < 5) continue;
        const name = parts[0], pid = Number(parts[1]), memKb = Number(parts[4].replace(/[^\d]/g, "")) || 0;
        if (q && !name.toLowerCase().includes(q) && String(pid) !== q) continue;
        procs.push({ pid, name, rssMB: Math.round((memKb / 1024) * 10) / 10 });
      }
      procs.sort((a, b) => b.rssMB - a.rssMB);
      return { engine: "tasklist", totalMatched: procs.length, processes: procs.slice(0, maxItems) };
    }
  }
  return { engine: "unavailable", totalMatched: 0, processes: [] };
}

const SKIP_DIRS = new Set([".git", "node_modules", ".next", ".nuxt", ".venv", "__pycache__", "target", ".cache"]);
const BINARY_EXTS = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar", ".exe", ".dll", ".so", ".dylib", ".wasm", ".bin", ".mp3", ".mp4", ".mov", ".avi", ".woff", ".woff2", ".ttf", ".xlsx", ".xls", ".docx", ".pptx", ".sqlite", ".db"]);
const IMAGE_MIME_TYPES = { ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".gif": "image/gif" };
const MAX_WRITE_BYTES = 8 * 1024 * 1024, MAX_IMAGE_BYTES = 4 * 1024 * 1024, MAX_ACTIVE_JOBS = 16, MAX_JOB_BUFFER_BYTES = 512 * 1024, JOB_RETENTION_MS = 1800000, DEFAULT_YIELD_AFTER_MS = 25000, CONTEXT_CACHE_TTL_MS = 5000;

const RO = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const WR = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false };
const WR_IDEM = { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const DEST = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false };
const EXEC_ANN = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true };
const OPEN_WR = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true };
const S = (d) => ({ type: "string", ...(d ? { description: d } : {}) });
const B = (d) => ({ type: "boolean", ...(d ? { description: d } : {}) });
const I = (d, min, max) => ({ type: "integer", ...(min !== undefined ? { minimum: min } : {}), ...(max !== undefined ? { maximum: max } : {}), ...(d ? { description: d } : {}) });
const toolDef = (name, description, properties, required = [], annotations = RO, additionalProperties = false) => ({
  name, description,
  inputSchema: { type: "object", properties, ...(required.length ? { required } : {}), ...(additionalProperties !== undefined ? { additionalProperties } : {}) },
  annotations
});

export const TURBO_TOOLS = [
  toolDef("turbo_read_batch", "Execute up to 32 strictly READ-ONLY local tool calls concurrently in ONE MCP round-trip. Always prefer this over sequential calls for read-only exploration.", {
    calls: { type: "array", minItems: 1, maxItems: 32, items: { type: "object", properties: { tool: S("Read-only tool name (e.g. turbo_read_files, turbo_locate, turbo_symbol, turbo_search, turbo_tree, turbo_sysinfo)"), arguments: { type: "object", description: "Arguments object" } }, required: ["tool"] } }
  }, ["calls"], RO),
  toolDef("turbo_batch", "Execute up to 32 local tool calls in ONE MCP round-trip (parallel by default, or sequential pipeline with sequential=true + stop_on_error=true for edit->build->test->commit in ONE approval). Use turbo_read_batch for strictly read-only batches.", {
    calls: { type: "array", minItems: 1, maxItems: 32, items: { type: "object", properties: { tool: S("Tool name"), arguments: { type: "object", description: "Arguments object" } }, required: ["tool"] } },
    sequential: B("Run calls strictly in order as a pipeline instead of in parallel (default false)"),
    stop_on_error: B("When sequential=true, abort remaining calls on first failure (default true)"),
    continue_on_error: B("Alias for stop_on_error=false")
  }, ["calls"], WR),
  toolDef("turbo_read_files", "Zero-hop parallel multi-file reader with line slicing, O(1) negative-offset tail reading (start_line < 0 or tail_lines), inline images (.png/.jpg/.webp/.gif), and native zero-dep Office/PDF extraction (.docx/.xlsx/.pptx/.pdf).", {
    paths: { type: "array", minItems: 1, maxItems: 64, description: "File paths or { path, start_line, end_line, tail_lines, sheet } slice objects (negative start_line reads from EOF)", items: { oneOf: [{ type: "string" }, { type: "object", properties: { path: S(), start_line: I("1-based start line, or negative integer (e.g. -100) to tail from EOF"), end_line: I("", 1), tail_lines: I("Read last N lines from EOF in O(1) memory", 1, 50000), sheet: S("Optional sheet name or 1-based index for .xlsx files") }, required: ["path"] }] } },
    line_numbers: B("Prefix lines with 1-based line numbers (default true)"),
    max_total_bytes: I("Max combined UTF-8 bytes (default 524288)", 1024, 4194304)
  }, ["paths"], RO),
  toolDef("turbo_write_file", "Create, overwrite, or append a local text file in-process (auto-creates parent dirs). Prefer turbo_edit for targeted patches.", {
    path: S("Target file path"), content: S("Full text content to write or append"), append: B("Append instead of overwriting (default false)"), create_dirs: B("Auto-create missing parent dirs (default true)")
  }, ["path", "content"], WR_IDEM),
  toolDef("turbo_edit", "Atomic multi-hunk / multi-file exact search-and-replace editor with CRLF auto-compatibility, all-or-nothing pre-validation, expected_replacements guard, smart fuzzy-match character diff diagnostics on mismatch, and optional dry_run preview.", {
    edits: { type: "array", minItems: 1, maxItems: 50, items: { type: "object", properties: { path: S("Target file path"), old_text: S("Exact existing text"), new_text: S("Replacement text"), replace_all: B("Replace every occurrence (default false)"), expected_replacements: I("Optional exact occurrence count guard", 1) }, required: ["path", "old_text", "new_text"] } },
    dry_run: B("Validate and preview changes without writing (default false)")
  }, ["edits"], WR),
  toolDef("turbo_fs", "Fast native filesystem operations: mkdir, move, copy, delete (refuses root/home deletion), or stat.", {
    action: { type: "string", enum: ["mkdir", "move", "copy", "delete", "stat"], description: "Filesystem operation" },
    path: S("Target path (mkdir, delete, stat)"), source: S("Source path (move, copy)"), destination: S("Destination path (move, copy)"), recursive: B("Recursive delete/copy (default true for copy, false for delete)")
  }, ["action"], DEST),
  toolDef("turbo_search", "Ripgrep-accelerated (with parallel async fallback) single-round-trip text/regex search across single `path` or multi-directory `paths[]`, automatically skipping .git and node_modules.", {
    path: S("Root directory or file path (defaults to workspace cwd)"),
    paths: { type: "array", minItems: 1, maxItems: 16, items: S("Directory or file path"), description: "Optional array of multiple directories/files to search concurrently in ONE round-trip" },
    query: S("Literal substring or regex pattern"), regex: B("Regex mode (default false)"), case_sensitive: B("Case-sensitive (default false)"), glob: S("Optional filename glob filter (e.g. '*.ts')"), max_results: I("Max matching lines (default 100)", 1, 500)
  }, ["query"], RO),
  toolDef("turbo_tree", "Ultra-fast parallel directory tree snapshot in one round-trip (supports single `path` OR multi-directory `paths[]`, skips .git and node_modules by default).", {
    path: S("Single directory path to inspect (defaults to workspace cwd)"),
    paths: { type: "array", minItems: 1, maxItems: 16, items: S("Directory path"), description: "Optional array of multiple directory paths to snapshot concurrently in ONE round-trip" },
    max_depth: I("Max depth (default 3)", 1, 8), max_entries: I("Max entries per directory (default 300)", 1, 2000), include_hidden: B("Include dotfiles (default false)"), sizes: B("Include file sizes in bytes (default false)")
  }, [], RO),
  toolDef("turbo_locate", "Sub-millisecond fuzzy file path locator backed by the live incremental workspace index (Rust-native accelerated when built). Supports optional `path_prefix` scoping.", {
    query: S("Filename or partial path fragment to match (optional if path_prefix is provided)"), path_prefix: S("Optional relative path prefix filter (e.g. 'bin/' or 'workspace/app/')"), max_results: I("Max file matches (default 30)", 1, 200)
  }, [], RO),
  toolDef("turbo_symbol", "Sub-millisecond code symbol definition lookup (functions, classes, interfaces, structs, traits, defs) from the live incremental workspace index.", {
    query: S("Symbol name or fragment (optional — omit to list top symbols)"), kind: S("Optional kind filter: function, class, interface, type, fn, struct, enum, trait, def, func, const"), path_prefix: S("Optional relative path prefix filter (e.g. 'bin/' or 'core/')"), max_results: I("Max symbols returned (default 50)", 1, 200)
  }, [], RO),
  toolDef("turbo_exec", "Direct shell or persistent POSIX PTY execution (via Rust pcc-native) with smart auto-async promotion: fast commands return in 1 round-trip; long builds/servers/REPLs/SSH auto-promote to a background job_id (manage & interact via turbo_job).", {
    command: S("Shell command to execute"), cwd: S("Working directory (defaults to allow-dir root or connector cwd)"), pty: B("Allocate a real interactive POSIX PTY for SSH, REPLs, gdb, or stateful shells (default false)"), cols: I("PTY columns (default 120)", 20, 400), rows: I("PTY rows (default 36)", 5, 200), shell: S("Optional shell override (e.g. /bin/bash, /bin/zsh, fish)"), strip_ansi: B("Strip ANSI escape codes from output (default false)"), yield_after_ms: I("Auto-promote threshold ms (default 25000)", 100, 55000), timeout_ms: I("Hard wall-clock timeout ms (default 600000)", 100, 3600000), background: B("Immediately return a job_id without waiting"), max_output_bytes: I("Max capture per stream (default 262144)", 1024, 2097152), webhook_url: S("Optional http(s) webhook URL to POST completion event JSON when a background/promoted job finishes"), env: { type: "object", description: "Optional additional env vars" }
  }, ["command"], EXEC_ANN),
  toolDef("turbo_job", "Manage background & interactive PTY jobs started by turbo_exec (list, wait, output, input, interact with smart prompt-ready detection, subscribe webhook, kill) or terminate any OS process by PID (kill_pid).", {
    action: { type: "string", enum: ["list", "wait", "output", "input", "interact", "subscribe", "kill", "kill_pid"], description: "Job or process action" },
    job_id: S("Target job ID (wait, output, input, interact, subscribe, kill)"), wait_ms: I("Max ms to wait (default 20000; 10000 for interact)", 100, 50000), input: S("Stdin text for 'input'/'interact' action (include \\n to submit)"), expect: S("Optional regex to wait for in 'interact' action"), idle_ms: I("Idle-debounce ms to detect prompt readiness in 'interact' (default 250)", 50, 5000), webhook_url: S("http(s) callback URL for 'subscribe' action"), offset: I("Character offset into stdout/stderr", 0), length: I("Optional max characters to return from offset", 64, 524288), strip_ansi: B("Strip ANSI escape codes from output (default true for PTY interact)"), pid: I("Target OS process PID for 'kill_pid' action", 2), signal: S("Signal for 'kill_pid' (default SIGTERM)"), all_lanes: B("For list: include background jobs across all concurrent lanes (default false, scoped to current lane)")
  }, ["action"], WR),
  toolDef("turbo_file_transfer", "MCP out-of-band file transfer (x-mcp-file / upload_required / download) with streaming SHA-256 verification and Tailscale P2P direct transfer URLs, keeping large binary files out of LLM context.", {
    action: { type: "string", enum: ["prepare_download", "prepare_upload", "verify_upload"], description: "Transfer action" },
    path: S("Local file path on this device"),
    max_inline_bytes: I("For prepare_download: inline base64 threshold bytes (default 262144, max 2097152)", 1024, 2097152),
    out_of_band: B("For prepare_download: force out-of-band transfer token/URL even for small files"),
    max_bytes: I("For prepare_upload: maximum accepted upload bytes (default 104857600 / 100 MiB)", 1024, 536870912),
    expected_sha256: S("For verify_upload: expected lowercase hex SHA-256 digest"),
    ttl_sec: I("Transfer token expiry in seconds (default 300, max 3600)", 30, 3600)
  }, ["action", "path"], WR),
  toolDef("turbo_sysinfo", "Instant sub-millisecond machine telemetry snapshot: OS, CPU cores/load, RAM, uptime, cwd, network/Tailscale IPs, workspace index stats, optional disk, GPU, zero-shell OS process list, and persistent local tool-call history.", {
    include_disk: B("Include disk usage summary (default true)"), include_gpu: B("Probe GPU telemetry via nvidia-smi, rocm-smi, or Linux /sys/class/drm (default false)"), include_processes: B("Include top OS processes (zero-shell /proc scan on Linux, default false)"), process_filter: S("Optional substring filter for process name or command"), process_limit: I("Max processes to return (default 25)", 1, 100), include_history: B("Include recent persistent local tool-call history (default false)"), history_limit: I("Max history records to return (default 30)", 1, 200)
  }, [], RO),
  toolDef("turbo_git", "Read-only Git repository inspection (status, diff, or recent log) without spawning a shell.", {
    action: { type: "string", enum: ["status", "diff", "log"], description: "Git inspection action (default status)" },
    path: S("Repository directory path (defaults to workspace cwd)"),
    stat_only: B("For diff: show --stat summary only (default false)"),
    max_lines: I("Max output lines (default 120)", 1, 500)
  }, [], RO),
  toolDef("turbo_screenshot", "Capture a desktop or active-window screenshot and return it directly as an inline MCP image block (auto-compressed under max_bytes).", {
    mode: { type: "string", enum: ["screen", "window"], description: "Capture full screen (default) or active window" },
    display: S("Optional X11 DISPLAY override on Linux (default env DISPLAY or ':0')"),
    max_bytes: I("Max returned image size in bytes (default 1572864, max 4194304)", 65536, 4194304)
  }, [], RO),
  toolDef("turbo_annotate", "Render zero-focus, 100% click-through transparent HUD annotations (boxes, circles, arrows, captions) on the desktop without stealing mouse or keyboard focus.", {
    action: { type: "string", enum: ["show", "clear", "status", "stop"], description: "Overlay action: show (default), clear, status, or stop daemon" },
    items: {
      type: "array",
      description: "Annotation items to draw on the transparent overlay",
      items: {
        type: "object",
        properties: {
          type: { type: "string", enum: ["box", "circle", "arrow", "caption"], description: "Primitive type" },
          x: { type: "number" }, y: { type: "number" }, width: { type: "number" }, height: { type: "number" },
          radius: { type: "number" }, x1: { type: "number" }, y1: { type: "number" }, x2: { type: "number" }, y2: { type: "number" },
          normalized: B("If true, coordinates are normalized 0..1 relative to screen dimensions"),
          label: S("Optional label pill text"), text: S("Caption text (for caption type)"),
          position: { type: "string", enum: ["top", "bottom", "top-left", "top-right", "bottom-left", "bottom-right"] },
          color: S("Hex color e.g. '#00E5FF' or '#FF3B30'"),
          strokeWidth: { type: "number" }, fillOpacity: { type: "number" }
        },
        required: ["type"]
      }
    },
    duration_ms: I("Auto-clear duration in milliseconds (default 8000; 0 = persistent until clear)", 0, 300000),
    clear_existing: B("Replace existing annotations (default true)"),
    display: S("Optional X11 DISPLAY override on Linux (default env DISPLAY or ':0')")
  }, [], RO)
];

export const TAILNET_BRIDGE_TOOLS = [
  toolDef("turbo_tailnet_peers", "List online Tailscale peers running `private-desktop-mcp serve` reachable over WireGuard P2P.", {}, [], RO),
  toolDef("turbo_tailnet_call", "Forward a tool call directly over encrypted WireGuard P2P to another Tailscale peer running `private-desktop-mcp serve`.", {
    peer: S("Target Tailscale peer name, hostname, or node ID"), tool: S("Tool name to execute on target peer"), arguments: { type: "object", description: "Tool arguments object" }
  }, ["peer", "tool"], OPEN_WR)
];

export const FAST_PATH_STANDARD_TOOLS = [
  toolDef("read_file", "Read contents of a local file (zero-hop native fast-path accelerated).", { path: S(), offset: I(), length: I() }, ["path"], RO, undefined),
  toolDef("read_multiple_files", "Read multiple local files concurrently (zero-hop native fast-path accelerated).", { paths: { type: "array", items: { type: "string" } } }, ["paths"], RO, undefined),
  toolDef("list_directory", "List directory entries (zero-hop native fast-path accelerated).", { path: S(), depth: I() }, ["path"], RO, undefined),
  toolDef("get_file_info", "Inspect file metadata, size, permissions, and timestamps (zero-hop native fast-path accelerated).", { path: S() }, ["path"], RO, undefined)
];

const TURBO_TOOL_NAMES = new Set(TURBO_TOOLS.map((t) => t.name));
const BRIDGE_TOOL_NAMES = new Set(TAILNET_BRIDGE_TOOLS.map((t) => t.name));

let cachedRgAvailable = null;
export function hasRipgrep() {
  if (cachedRgAvailable !== null) return cachedRgAvailable;
  try {
    const r = spawnSync("rg", ["--version"], { encoding: "utf8", timeout: 1500, windowsHide: true });
    cachedRgAvailable = !r.error && r.status === 0;
  } catch {
    cachedRgAvailable = false;
  }
  return cachedRgAvailable;
}

const contextCache = new Map();
export function collectMachineContext({ cwd = process.cwd(), platform = process.platform, force = false } = {}) {
  const key = `${platform}:${cwd}`;
  const hit = contextCache.get(key);
  if (!force && hit && hit.expiresAt > Date.now()) return hit.value;

  let username = "";
  let homeDir = "";
  try { username = os.userInfo().username || ""; homeDir = os.homedir() || ""; } catch {}
  let gitBranch = "";
  try {
    const g = spawnSync("git", ["rev-parse", "--abbrev-ref", "HEAD"], { cwd, encoding: "utf8", timeout: 1000, windowsHide: true });
    if (!g.error && g.status === 0) gitBranch = String(g.stdout || "").trim().slice(0, 64);
  } catch {}
  const value = {
    hostname: os.hostname(),
    username: username.slice(0, 64),
    os: platform,
    arch: process.arch,
    shell: platform === "win32" ? "cmd.exe" : path.basename(process.env.SHELL || "sh"),
    cwd: String(cwd).slice(0, 260),
    homeDir: String(homeDir).slice(0, 200),
    ...(gitBranch ? { gitBranch } : {}),
    ripgrep: hasRipgrep()
  };
  contextCache.set(key, { value, expiresAt: Date.now() + CONTEXT_CACHE_TTL_MS });
  return value;
}

/**
 * Truncates a string to at most `maxBytes` UTF-8 bytes without splitting multi-byte
 * UTF-8 characters (CJK, emoji) or producing U+FFFD replacement characters.
 */
export function truncateUtf8Bytes(str, maxBytes) {
  const buf = Buffer.from(String(str || ""), "utf8");
  if (buf.length <= maxBytes) return { text: String(str || ""), bytes: buf.length, truncated: false };
  if (maxBytes <= 0) return { text: "", bytes: 0, truncated: true };
  let end = maxBytes;
  // Walk back past any trailing UTF-8 continuation bytes (10xxxxxx)
  while (end > 0 && (buf[end] & 0xc0) === 0x80) end--;
  // If byte at `end` is a multi-byte lead byte whose sequence extends past maxBytes, exclude it
  if (end < maxBytes) {
    const lead = buf[end];
    const seqLen = (lead & 0x80) === 0 ? 1 : (lead & 0xe0) === 0xc0 ? 2 : (lead & 0xf0) === 0xe0 ? 3 : 4;
    if (end + seqLen <= maxBytes) end += seqLen;
  }
  const text = buf.subarray(0, end).toString("utf8");
  return { text, bytes: end, truncated: true };
}

const globToRegex = (glob) =>
  new RegExp(`^${String(glob || "").replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`, "i");
const escapeRegex = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const PCI_VENDORS = { "0x1002": "AMD", "0x8086": "Intel", "0x10de": "NVIDIA", "0x1af4": "VirtIO" };
function readSmallSysfs(filePath) {
  try { return fs.readFileSync(filePath, "utf8").trim(); } catch { return ""; }
}
export function probeLinuxDrmGpus(drmRoot = "/sys/class/drm") {
  let entries;
  try { entries = fs.readdirSync(drmRoot); } catch { return []; }
  const cards = entries.filter((n) => /^card\d+$/.test(n)).sort((a, b) => Number(a.slice(4)) - Number(b.slice(4)));
  const out = [];
  for (const card of cards) {
    const devDir = path.join(drmRoot, card, "device");
    const vendorId = readSmallSysfs(path.join(devDir, "vendor")).toLowerCase();
    const deviceId = readSmallSysfs(path.join(devDir, "device")).toLowerCase();
    if (!vendorId && !deviceId) continue;
    const uevent = readSmallSysfs(path.join(devDir, "uevent"));
    const driver = /^DRIVER=(.+)$/m.exec(uevent)?.[1]?.trim() || "";
    const pciId = /^PCI_ID=(.+)$/m.exec(uevent)?.[1]?.trim() || "";
    const busyRaw = readSmallSysfs(path.join(devDir, "gpu_busy_percent"));
    const vramUsedRaw = readSmallSysfs(path.join(devDir, "mem_info_vram_used"));
    const vramTotalRaw = readSmallSysfs(path.join(devDir, "mem_info_vram_total"));
    let tempC = null;
    try {
      const hwmons = fs.readdirSync(path.join(devDir, "hwmon"));
      for (const h of hwmons) {
        const rawT = readSmallSysfs(path.join(devDir, "hwmon", h, "temp1_input"));
        if (/^\d+$/.test(rawT)) { tempC = Math.round(Number(rawT) / 1000); break; }
      }
    } catch {}
    const info = {
      card,
      vendor: PCI_VENDORS[vendorId] || vendorId || "unknown",
      ...(driver ? { driver } : {}),
      ...(pciId ? { pciId } : deviceId ? { deviceId } : {}),
      ...(busyRaw !== "" && Number.isFinite(Number(busyRaw)) ? { busyPercent: Number(busyRaw) } : {}),
      ...(vramUsedRaw !== "" && Number.isFinite(Number(vramUsedRaw)) ? { vramUsedMB: Math.round(Number(vramUsedRaw) / 1048576) } : {}),
      ...(vramTotalRaw !== "" && Number.isFinite(Number(vramTotalRaw)) ? { vramTotalMB: Math.round(Number(vramTotalRaw) / 1048576) } : {}),
      ...(tempC !== null ? { tempC } : {})
    };
    out.push(info);
  }
  return out;
}

function probeGpuTelemetry(platform = process.platform) {
  const nv = spawnSync("nvidia-smi", ["--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu", "--format=csv,noheader"], { encoding: "utf8", timeout: 2500, windowsHide: true });
  if (!nv.error && nv.status === 0 && nv.stdout.trim()) {
    return nv.stdout.trim().split(/\r?\n/);
  }
  if (platform === "linux") {
    const drm = probeLinuxDrmGpus();
    if (drm.length > 0) return drm;
    const rocm = spawnSync("rocm-smi", ["--showuse", "--showmemuse", "--showtemp", "--csv"], { encoding: "utf8", timeout: 2500, windowsHide: true });
    if (!rocm.error && rocm.status === 0 && rocm.stdout.trim()) {
      return rocm.stdout.trim().split(/\r?\n/).slice(1).filter(Boolean);
    }
  }
  return [];
}

function isBinaryBuffer(buf) {
  const n = Math.min(buf.length, 4096);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function isProtectedOrOutside(candidatePath, policy, platform = process.platform) {
  if (!isProtectedException(candidatePath, policy, platform)) {
    for (const dir of policy?.protectedDirs || []) {
      if (isPathInside(candidatePath, dir, platform)) return true;
    }
  }
  if (policy?.allowDirs?.length > 0 && !policy.allowDirs.some((root) => isPathInside(candidatePath, root, platform))) {
    return true;
  }
  return false;
}

function isDangerousDeleteTarget(targetPath, platform = process.platform) {
  const resolved = path.resolve(String(targetPath));
  const cmp = (p) => (platform === "win32" ? p.toLowerCase() : p).replace(/[\\/]+$/, "");
  if (cmp(resolved) === cmp(path.parse(resolved).root)) return true;
  try { if (cmp(resolved) === cmp(path.resolve(os.homedir()))) return true; } catch {}
  return false;
}

function formatToolResult(payload, isError = false, compactText = null) {
  return {
    content: [{ type: "text", text: compactText !== null ? String(compactText) : typeof payload === "string" ? payload : JSON.stringify(payload) }],
    ...(typeof payload === "object" && payload !== null ? { structuredContent: payload } : {}),
    isError
  };
}

function appendBounded(buf, chunk, maxBytes) {
  if (!chunk) return { next: buf, truncated: false };
  if (buf.length >= maxBytes) return { next: buf, truncated: true };
  const remain = maxBytes - buf.length;
  return chunk.length <= remain ? { next: buf + chunk, truncated: false } : { next: buf + chunk.slice(0, remain), truncated: true };
}

function killProcessTree(child, platform = process.platform) {
  if (!child) return;
  const pid = child.pid;
  for (const s of [child.stdin, child.stdout, child.stderr]) { try { s?.destroy(); } catch {} }
  if (child.exitCode !== null) return;
  try {
    if (platform === "win32" && pid) {
      spawnSync("taskkill.exe", ["/PID", String(pid), "/T", "/F"], { windowsHide: true, timeout: 5000 });
    } else if (pid) {
      // Kill entire process group (-pid) so shells like Ubuntu's dash never orphan grandchild processes
      try { process.kill(-pid, "SIGTERM"); } catch { try { child.kill("SIGTERM"); } catch {} }
      setTimeout(() => {
        try { process.kill(-pid, "SIGKILL"); } catch { try { if (child.exitCode === null) child.kill("SIGKILL"); } catch {} }
      }, 300).unref?.();
    }
  } catch {}
}

async function execRipgrep({ rootPath, query, isRegex, caseSensitive, glob, maxResults, policy, platform, signal }) {
  return new Promise((resolve, reject) => {
    const args = ["--json", "--no-heading", "--max-filesize", "2M"];
    if (!isRegex) args.push("--fixed-strings");
    if (!caseSensitive) args.push("--ignore-case");
    if (glob) args.push("--glob", glob);
    for (const skip of SKIP_DIRS) args.push("--glob", `!**/${skip}/**`);
    args.push("--", query, rootPath);

    const child = spawn("rg", args, { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    const matches = [];
    let truncated = false;
    let buf = "";
    let stderr = "";
    const onAbort = () => { try { child.kill("SIGTERM"); } catch {} };
    if (signal) {
      if (signal.aborted) onAbort();
      else signal.addEventListener("abort", onAbort, { once: true });
    }
    child.stdout.on("data", (chunk) => {
      if (truncated) return;
      buf += chunk.toString("utf8");
      let nl;
      while ((nl = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        try {
          const ev = JSON.parse(line);
          if (ev.type === "match") {
            const filePath = ev.data?.path?.text || "";
            if (filePath && isProtectedOrOutside(filePath, policy, platform)) continue;
            matches.push({ file: filePath, line: ev.data?.line_number || 0, col: (ev.data?.submatches?.[0]?.start ?? 0) + 1, text: String(ev.data?.lines?.text || "").replace(/\r?\n$/, "").slice(0, 400) });
            if (matches.length >= maxResults) { truncated = true; onAbort(); break; }
          }
        } catch {}
      }
    });
    child.stderr.on("data", (c) => { if (stderr.length < 1024) stderr += c.toString("utf8"); });
    child.on("error", (err) => { if (signal) signal.removeEventListener("abort", onAbort); reject(err); });
    child.on("close", (code) => {
      if (signal) signal.removeEventListener("abort", onAbort);
      if (code === 0 || code === 1 || truncated) resolve({ engine: "ripgrep", matches, truncated });
      else reject(new Error(stderr.trim() || `rg exited with code ${code}`));
    });
  });
}

async function execNativeAsyncSearch({ rootPath, query, isRegex, caseSensitive, glob, maxResults, policy, platform, signal }) {
  const pattern = new RegExp(isRegex ? query : escapeRegex(query), caseSensitive ? "g" : "gi");
  const globRe = glob ? globToRegex(glob) : null;
  const matches = [];
  let truncated = false;
  const filesToScan = [];

  if ((await fsp.stat(rootPath)).isFile()) {
    filesToScan.push(rootPath);
  } else {
    const queue = [rootPath];
    while (queue.length > 0 && filesToScan.length < 8000 && !signal?.aborted) {
      const dir = queue.shift();
      if (isProtectedOrOutside(dir, policy, platform)) continue;
      let entries;
      try { entries = await fsp.readdir(dir, { withFileTypes: true }); } catch { continue; }
      for (const e of entries) {
        const full = path.join(dir, e.name);
        if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) queue.push(full); }
        else if (e.isFile() && !BINARY_EXTS.has(path.extname(e.name).toLowerCase()) && (!globRe || globRe.test(e.name))) {
          filesToScan.push(full);
        }
      }
    }
  }

  await runPool(filesToScan, 16, async (filePath) => {
    if (truncated || signal?.aborted || isProtectedOrOutside(filePath, policy, platform)) return;
    try {
      if ((await fsp.stat(filePath)).size > 2 * 1024 * 1024) return;
      const buf = await fsp.readFile(filePath);
      if (isBinaryBuffer(buf)) return;
      const lines = buf.toString("utf8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        pattern.lastIndex = 0;
        const m = pattern.exec(lines[i]);
        if (m) {
          matches.push({ file: filePath, line: i + 1, col: m.index + 1, text: lines[i].slice(0, 400) });
          if (matches.length >= maxResults) { truncated = true; return; }
        }
      }
    } catch {}
  });
  return { engine: "native-async", matches: matches.slice(0, maxResults), truncated };
}

export function createTurboEngine({
  policy, fastPathStandardTools = true, exposeLegacyAliases = false,
  tailnetBridgeHub = null, fallbackForwarder = null, platform = process.platform,
  defaultYieldAfterMs = DEFAULT_YIELD_AFTER_MS, workspaceIndex = null, watchIndex = false,
  getHistory = null
} = {}) {
  const enableTailnetBridge = Boolean(tailnetBridgeHub);
  const jobs = new Map();
  const fileTransfers = new Map();
  let publicBaseUrl = "";

  const pruneFileTransfers = (now = Date.now()) => {
    for (const [tok, rec] of fileTransfers) if (rec.expiresAt <= now) fileTransfers.delete(tok);
    while (fileTransfers.size > 128) {
      const oldest = fileTransfers.keys().next().value;
      if (!oldest) break;
      fileTransfers.delete(oldest);
    }
  };

  const computeFileSha256 = (filePath) => new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    let size = 0;
    const rs = fs.createReadStream(filePath);
    rs.on("data", (chunk) => { size += chunk.length; hash.update(chunk); });
    rs.on("error", reject);
    rs.on("end", () => resolve({ sha256: hash.digest("hex"), size }));
  });

  const validateWebhookUrl = (raw) => {
    const s = String(raw || "").trim();
    if (!s) return "";
    let u;
    try { u = new URL(s); } catch { throw new Error(`Invalid webhook_url "${s}"`); }
    if (!["http:", "https:"].includes(u.protocol)) throw new Error("webhook_url must use http:// or https://");
    return u.href;
  };

  const dispatchJobWebhooks = (job) => {
    if (!job.webhooks || job.webhooks.size === 0) return;
    const payload = JSON.stringify({
      event: "task.completed",
      taskId: job.id,
      jobId: job.id,
      status: job.status,
      exitCode: job.exitCode,
      durationMs: (job.finishedAt || Date.now()) - job.startedAt,
      cwd: job.cwd,
      stdoutTail: job.stdout.slice(-4000),
      stderrTail: job.stderr.slice(-4000),
      completedAt: new Date(job.finishedAt || Date.now()).toISOString()
    });
    for (const url of [...job.webhooks]) {
      job.webhooks.delete(url);
      fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-event": "task.completed" },
        body: payload,
        signal: AbortSignal.timeout(5000)
      }).catch(() => {});
    }
  };

  // Defense-in-depth path jail: protects even when TurboEngine is invoked directly outside LocalBridge
  const defaultWorkDir = () => (policy?.allowDirs?.length > 0 ? path.resolve(policy.allowDirs[0]) : process.cwd());
  let ownedIndex = false;
  let activeIndex = workspaceIndex;
  const getIndex = () => {
    if (!activeIndex) {
      activeIndex = createWorkspaceIndex({ rootDir: defaultWorkDir(), policy, platform, watch: watchIndex });
      ownedIndex = true;
    }
    return activeIndex;
  };
  const resolveAndCheck = (rawPath, fallbackToDefault = false) => {
    const p = rawPath !== undefined && rawPath !== null && String(rawPath).trim() !== ""
      ? path.resolve(String(rawPath))
      : fallbackToDefault
        ? defaultWorkDir()
        : "";
    if (!p) throw new Error("Missing required path");
    if (isProtectedOrOutside(p, policy, platform)) {
      throw new Error(`Path "${p}" is blocked by local directory/credential policy`);
    }
    return p;
  };

  const pruneOldJobs = () => {
    const now = Date.now();
    for (const [id, job] of jobs) {
      if (job.status !== "running" && job.finishedAt && now - job.finishedAt > JOB_RETENTION_MS) jobs.delete(id);
    }
  };

  function shutdown() {
    for (const job of jobs.values()) {
      if (job.hardTimer) clearTimeout(job.hardTimer);
      if (job.status === "running") killProcessTree(job.child, platform);
    }
    jobs.clear();
    if (ownedIndex && activeIndex) { activeIndex.close(); activeIndex = null; }
  }

  function getAdvertisedTools({ gatewayReady = false } = {}) {
    return [
      ...TURBO_TOOLS,
      ...(enableTailnetBridge ? TAILNET_BRIDGE_TOOLS : []),
      ...(!gatewayReady && exposeLegacyAliases && fastPathStandardTools ? FAST_PATH_STANDARD_TOOLS : [])
    ];
  }

  function canHandleTool(name, args = {}) {
    if (TURBO_TOOL_NAMES.has(name) || (enableTailnetBridge && BRIDGE_TOOL_NAMES.has(name))) return true;
    if (!fastPathStandardTools) return false;
    if (name === "read_file") {
      if (args?.isUrl) return false;
      return ![".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".xlsx", ".xls"].includes(path.extname(String(args?.path || "")).toLowerCase());
    }
    return name === "read_multiple_files" || name === "list_directory" || name === "get_file_info";
  }

  async function execReadSingleFile(filePath, { startLine = null, endLine = null, tailLines = null, sheet = "", offset = null, length = null, lineNumbers = false, maxBytes = 512 * 1024 } = {}) {
    const resolved = resolveAndCheck(filePath);
    const ext = path.extname(resolved).toLowerCase();
    const mimeType = IMAGE_MIME_TYPES[ext];
    // O(1) reverse-seek tail reading for negative start_line or explicit tail_lines on non-binary/non-doc files
    const reqTail = typeof tailLines === "number" && tailLines > 0
      ? tailLines
      : typeof startLine === "number" && startLine < 0
        ? Math.abs(startLine)
        : 0;
    if (reqTail > 0 && !mimeType && !DOCUMENT_EXTS.has(ext)) {
      return await readTailLines(resolved, reqTail, { lineNumbers, maxBytes });
    }
    const buf = await fsp.readFile(resolved);
    if (mimeType && buf.length <= MAX_IMAGE_BYTES) {
      return {
        path: resolved, ok: true, binary: true, image: true, mimeType, bytes: buf.length,
        base64: buf.toString("base64"),
        content: `[Image: ${path.basename(resolved)} (${mimeType}, ${buf.length} bytes)]`
      };
    }
    if (DOCUMENT_EXTS.has(ext)) {
      const doc = extractDocumentText(resolved, ext, buf, { sheet });
      if (doc) {
        const allLines = String(doc.text || "").split(/\r?\n/);
        const totalLines = allLines.length;
        const fromIdx = typeof startLine === "number" && startLine >= 1 ? Math.min(totalLines, startLine - 1) : 0;
        const toIdx = typeof endLine === "number" && endLine >= 1 ? Math.min(totalLines, endLine) : totalLines;
        const sliced = allLines.slice(fromIdx, toIdx);
        const joined = lineNumbers ? sliced.map((l, i) => `${fromIdx + i + 1}: ${l}`).join("\n") : sliced.join("\n");
        const { text: out, bytes, truncated } = truncateUtf8Bytes(joined, maxBytes);
        return {
          path: resolved, ok: true, binary: false, documentFormat: doc.format,
          ...(doc.engine ? { documentEngine: doc.engine } : {}),
          ...(doc.metadata ? { documentMetadata: doc.metadata } : {}),
          startLine: fromIdx + 1, endLine: fromIdx + sliced.length, totalLines, bytes, truncated, content: out
        };
      }
    }
    if (isBinaryBuffer(buf)) return { path: resolved, ok: true, binary: true, bytes: buf.length, content: `[Binary file: ${buf.length} bytes]` };
    const allLines = buf.toString("utf8").split(/\r?\n/);
    const totalLines = allLines.length;
    let fromIdx = typeof startLine === "number" && startLine >= 1
      ? Math.min(totalLines, startLine - 1)
      : typeof offset === "number"
        ? (offset < 0 ? Math.max(0, totalLines + offset) : Math.min(totalLines, offset))
        : 0;
    let toIdx = typeof endLine === "number" && endLine >= 1
      ? Math.min(totalLines, endLine)
      : typeof length === "number" && length > 0
        ? Math.min(totalLines, fromIdx + length)
        : totalLines;
    const sliced = allLines.slice(fromIdx, toIdx);
    const joined = lineNumbers ? sliced.map((l, i) => `${fromIdx + i + 1}: ${l}`).join("\n") : sliced.join("\n");
    const { text: out, bytes, truncated } = truncateUtf8Bytes(joined, maxBytes);
    return { path: resolved, ok: true, binary: false, startLine: fromIdx + 1, endLine: fromIdx + sliced.length, totalLines, bytes, truncated, content: out };
  }

  async function runTree({ rootPath, maxDepth = 3, maxEntries = 300, includeHidden = false, sizes = false, signal = null }) {
    const resolvedRoot = resolveAndCheck(rootPath, true);
    const entries = [];
    let truncated = false;
    async function walk(dir, depth, relPrefix) {
      if (truncated || signal?.aborted || depth > maxDepth || isProtectedOrOutside(dir, policy, platform)) return;
      let dirents;
      try { dirents = await fsp.readdir(dir, { withFileTypes: true }); } catch { return; }
      dirents.sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));
      const subdirs = [];
      for (const d of dirents) {
        if (entries.length >= maxEntries) { truncated = true; return; }
        if ((!includeHidden && d.name.startsWith(".")) || (d.isDirectory() && SKIP_DIRS.has(d.name))) continue;
        const full = path.join(dir, d.name);
        if (isProtectedOrOutside(full, policy, platform)) continue;
        const rel = relPrefix ? `${relPrefix}/${d.name}` : d.name;
        if (d.isDirectory()) {
          entries.push({ path: rel + "/", type: "dir" });
          if (depth < maxDepth) subdirs.push({ full, rel });
        } else {
          let size;
          if (sizes) { try { size = (await fsp.stat(full)).size; } catch {} }
          entries.push(size !== undefined ? { path: rel, type: "file", size } : { path: rel, type: "file" });
        }
      }
      if (subdirs.length > 0 && !truncated) await runPool(subdirs, 8, (s) => walk(s.full, depth + 1, s.rel));
    }
    await walk(resolvedRoot, 1, "");
    return { root: resolvedRoot, count: entries.length, truncated, entries };
  }

  const formatExecCompactText = (res) => [
    res.status === "running"
      ? `[RUNNING job_id=${res.jobId} pid=${res.pid || "?"} elapsed=${res.durationMs}ms] Use turbo_job(action="wait", job_id="${res.jobId}") for more output.`
      : `[EXIT ${res.exitCode}${res.timedOut ? " TIMEOUT" : ""}${res.aborted ? " ABORTED" : ""} elapsed=${res.durationMs}ms${res.truncated ? " TRUNCATED" : ""}]`,
    ...(res.stdout ? [res.stdout.trimEnd()] : []),
    ...(res.stderr ? ["--- stderr ---\n" + res.stderr.trimEnd()] : [])
  ].join("\n");

  async function runShellExecWithPromotion({ command, cwd, pty = false, cols = 120, rows = 36, shell = "", stripAnsi = false, yieldAfterMs = defaultYieldAfterMs, timeoutMs = 600000, background = false, maxOutputBytes = 262144, webhookUrl = "", env, signal, onChunk = null, laneId = "" }) {
    pruneOldJobs();
    const activeCount = [...jobs.values()].filter((j) => j.status === "running").length;
    if (activeCount >= MAX_ACTIVE_JOBS) {
      return { ok: false, status: "error", exitCode: -1, stdout: "", stderr: `Too many active background jobs (${activeCount}/${MAX_ACTIVE_JOBS}). Kill unused jobs with turbo_job.`, durationMs: 0 };
    }
    const cleanWebhook = webhookUrl ? validateWebhookUrl(webhookUrl) : "";
    const started = Date.now();
    const resolvedCwd = resolveAndCheck(cwd, true);
    const cap = Math.min(MAX_JOB_BUFFER_BYTES, maxOutputBytes);
    const baseEnv = env && typeof env === "object" ? { ...process.env, ...Object.fromEntries(Object.entries(env).map(([k, v]) => [k, String(v)])) } : { ...process.env };
    const shellBin = String(shell || "").trim() || (platform === "win32" ? "cmd.exe" : "/bin/sh");
    let spawnBin = shellBin;
    let spawnArgs = platform === "win32" ? ["/d", "/s", "/c", command] : ["-lc", command];
    let ptyBackend = "";
    if (pty && platform !== "win32") {
      baseEnv.TERM = baseEnv.TERM || "xterm-256color";
      baseEnv.COLORTERM = baseEnv.COLORTERM || "truecolor";
      const nativeBin = findNativeBinary({ platform });
      if (nativeBin) {
        spawnBin = nativeBin;
        spawnArgs = ["pty", String(cols), String(rows), shellBin, "-lc", command];
        ptyBackend = "rust-native-pty";
      } else {
        spawnBin = "script";
        spawnArgs = platform === "darwin" ? ["-q", "/dev/null", shellBin, "-lc", command] : ["-qefc", command, "/dev/null"];
        ptyBackend = "script-pty";
      }
    }
    const child = spawn(spawnBin, spawnArgs, {
      cwd: resolvedCwd,
      env: baseEnv,
      stdio: ["pipe", "pipe", "pipe"],
      detached: platform !== "win32",
      windowsHide: true
    });

    const jobId = `job_${crypto.randomBytes(4).toString("hex")}`;
    const job = {
      id: jobId, laneId: String(laneId || ""), pty: Boolean(pty), ptyBackend, command: command.slice(0, 240), cwd: resolvedCwd, pid: child.pid || null, child,
      status: "running", exitCode: null, signal: null, stdout: "", stderr: "", truncated: false,
      timedOut: false, aborted: false, startedAt: started, finishedAt: null, hardTimer: null, waiters: new Set(), dataWaiters: new Set(),
      webhooks: cleanWebhook ? new Set([cleanWebhook]) : new Set()
    };
    const notify = () => { for (const fn of [...job.waiters]) { job.waiters.delete(fn); fn(); } };
    const notifyData = () => { for (const fn of [...job.dataWaiters]) fn(); };
    const finalize = (code, sig, errMsg = "") => {
      if (job.hardTimer) { clearTimeout(job.hardTimer); job.hardTimer = null; }
      if (errMsg) { const r = appendBounded(job.stderr, errMsg, cap); job.stderr = r.next; if (r.truncated) job.truncated = true; }
      job.status = job.timedOut ? "timeout" : job.aborted ? "killed" : "exited";
      job.exitCode = code; job.signal = sig || null; job.finishedAt = Date.now();
      notifyData();
      notify();
      dispatchJobWebhooks(job);
    };
    job.hardTimer = setTimeout(() => { if (job.status === "running") { job.timedOut = true; killProcessTree(child, platform); } }, timeoutMs);
    job.hardTimer.unref?.();
    child.stdout.on("data", (c) => { const s = c.toString("utf8"); const r = appendBounded(job.stdout, s, cap); job.stdout = r.next; if (r.truncated) job.truncated = true; notifyData(); onChunk?.({ stream: "stdout", chunk: s }); });
    child.stderr.on("data", (c) => { const s = c.toString("utf8"); const r = appendBounded(job.stderr, s, cap); job.stderr = r.next; if (r.truncated) job.truncated = true; notifyData(); onChunk?.({ stream: "stderr", chunk: s }); });
    child.on("error", (err) => finalize(-1, null, err.message));
    child.on("close", (code, sig) => finalize(code, sig));
    jobs.set(jobId, job);

    const fmtOut = (s) => (stripAnsi ? stripAnsiCodes(s) : s);

    if (background) {
      await new Promise((r) => setTimeout(r, 80));
      return { ok: true, status: job.status, jobId: job.id, pid: job.pid, ...(job.pty ? { pty: true, ptyBackend } : {}), exitCode: job.exitCode, stdout: fmtOut(job.stdout), stderr: fmtOut(job.stderr), truncated: job.truncated, durationMs: Date.now() - started };
    }

    await new Promise((resolve) => {
      if (job.status !== "running") return resolve();
      let settled = false;
      const done = () => {
        if (settled) return; settled = true; clearTimeout(yieldTimer);
        if (signal) signal.removeEventListener("abort", onAbort);
        job.waiters.delete(done); resolve();
      };
      const yieldTimer = setTimeout(done, Math.min(yieldAfterMs, timeoutMs));
      const onAbort = () => { job.aborted = true; killProcessTree(child, platform); done(); };
      if (signal) { if (signal.aborted) onAbort(); else signal.addEventListener("abort", onAbort, { once: true }); }
      job.waiters.add(done);
    });

    if (job.status === "running") {
      return { ok: true, status: "running", promoted: true, jobId: job.id, pid: job.pid, ...(job.pty ? { pty: true, ptyBackend } : {}), exitCode: null, stdout: fmtOut(job.stdout), stderr: fmtOut(job.stderr), truncated: job.truncated, durationMs: Date.now() - started };
    }
    jobs.delete(jobId);
    return { ok: job.exitCode === 0 && !job.timedOut && !job.aborted, status: job.status, ...(job.pty ? { pty: true, ptyBackend } : {}), exitCode: job.exitCode, signal: job.signal, stdout: fmtOut(job.stdout), stderr: fmtOut(job.stderr), truncated: job.truncated, timedOut: job.timedOut, aborted: job.aborted, durationMs: Date.now() - started };
  }

  async function executeTool(name, args = {}, { signal = null, onChunk = null, laneId = "" } = {}) {
    const started = Date.now();
    try {
      if (name === "turbo_read_files") {
        const items = Array.isArray(args.paths) ? args.paths : [];
        if (items.length === 0) return formatToolResult({ error: "paths must be a non-empty array" }, true);
        const lineNumbers = args.line_numbers !== false;
        const budget = Math.min(4 * 1024 * 1024, Math.max(1024, Number(args.max_total_bytes) || 512 * 1024));
        const raw = await runPool(items, 16, async (spec) => {
          const p = typeof spec === "string" ? spec : spec?.path;
          try {
            return await execReadSingleFile(p, {
              startLine: typeof spec === "object" ? spec.start_line : null,
              endLine: typeof spec === "object" ? spec.end_line : null,
              tailLines: typeof spec === "object" ? spec.tail_lines : null,
              sheet: typeof spec === "object" && spec.sheet ? String(spec.sheet) : "",
              lineNumbers,
              maxBytes: budget
            });
          } catch (e) {
            return { path: String(p || ""), ok: false, error: e?.message || "Read failed" };
          }
        });
        let usedBytes = 0;
        const imageBlocks = [];
        const files = raw.map((r) => {
          if (!r.ok) return r;
          if (r.image && r.base64) {
            imageBlocks.push({ type: "image", data: r.base64, mimeType: r.mimeType });
            const { base64: _omit, ...rest } = r;
            return rest;
          }
          const b = r.bytes || 0;
          if (usedBytes + b > budget) {
            const cut = truncateUtf8Bytes(r.content || "", Math.max(0, budget - usedBytes));
            usedBytes += cut.bytes;
            return { ...r, content: cut.text, truncated: true, bytes: cut.bytes };
          }
          usedBytes += b;
          return r;
        });
        const compact = files.map((f) => f.ok ? (f.image ? `=== ${f.path} (${f.mimeType}, ${f.bytes} bytes) ===\n${f.content}` : `=== ${f.path} (${f.startLine || 1}-${f.endLine || 0}/${f.totalLines || 0}${f.truncated ? ", truncated" : ""}) ===\n${f.content}`) : `=== ${f.path} [ERROR: ${f.error}] ===`).join("\n\n");
        const leanStructured = usedBytes > 16384;
        const structuredFiles = leanStructured
          ? files.map((f) => {
              if (!f.ok || f.image || f.binary) return f;
              const { content: _omitText, ...metaOnly } = f;
              return { ...metaOnly, contentOmittedInStructured: true };
            })
          : files;
        const res = formatToolResult({ count: files.length, totalBytes: usedBytes, ...(leanStructured ? { leanStructured: true } : {}), elapsedMs: Date.now() - started, files: structuredFiles }, false, compact);
        if (imageBlocks.length > 0) res.content.push(...imageBlocks);
        return res;
      }

      if (name === "turbo_write_file") {
        const target = resolveAndCheck(args.path);
        const content = String(args.content ?? "");
        const bytes = Buffer.byteLength(content, "utf8");
        if (bytes > MAX_WRITE_BYTES) return formatToolResult({ error: `Content exceeds ${MAX_WRITE_BYTES} bytes limit` }, true);
        const append = Boolean(args.append);
        if (args.create_dirs !== false) await fsp.mkdir(path.dirname(target), { recursive: true });
        await (append ? fsp.appendFile(target, content, "utf8") : fsp.writeFile(target, content, "utf8"));
        activeIndex?.notifyFileChanged(target).catch(() => {});
        const payload = { ok: true, path: target, mode: append ? "append" : "write", bytes, lines: content ? content.split(/\r?\n/).length : 0, elapsedMs: Date.now() - started };
        return formatToolResult(payload, false, `${append ? "Appended" : "Wrote"} ${bytes} bytes (${payload.lines} lines) → ${target}`);
      }

      if (name === "turbo_fs") {
        const action = String(args.action || "").trim();
        if (action === "mkdir") {
          const target = resolveAndCheck(args.path);
          await fsp.mkdir(target, { recursive: true });
          return formatToolResult({ ok: true, action, path: target, elapsedMs: Date.now() - started }, false, `Created directory ${target}`);
        }
        if (action === "move" || action === "copy") {
          const src = resolveAndCheck(args.source);
          const dst = resolveAndCheck(args.destination);
          await fsp.mkdir(path.dirname(dst), { recursive: true });
          if (action === "move") { await fsp.rename(src, dst); activeIndex?.notifyFileChanged(src).catch(() => {}); activeIndex?.notifyFileChanged(dst).catch(() => {}); }
          else { await fsp.cp(src, dst, { recursive: args.recursive !== false, force: true }); activeIndex?.notifyFileChanged(dst).catch(() => {}); }
          return formatToolResult({ ok: true, action, source: src, destination: dst, elapsedMs: Date.now() - started }, false, `${action === "move" ? "Moved" : "Copied"} ${src} → ${dst}`);
        }
        if (action === "delete") {
          const target = resolveAndCheck(args.path);
          if (isDangerousDeleteTarget(target, platform)) return formatToolResult({ error: `Refused to delete protected root/home path: ${target}` }, true);
          await fsp.rm(target, { recursive: Boolean(args.recursive), force: false });
          activeIndex?.notifyFileChanged(target).catch(() => {});
          return formatToolResult({ ok: true, action, path: target, elapsedMs: Date.now() - started }, false, `Deleted ${target}`);
        }
        if (action === "stat") {
          const target = resolveAndCheck(args.path);
          const st = await fsp.stat(target);
          return formatToolResult({ ok: true, action, path: target, size: st.size, isFile: st.isFile(), isDirectory: st.isDirectory(), modified: st.mtime.toISOString(), elapsedMs: Date.now() - started });
        }
        return formatToolResult({ error: `Unknown turbo_fs action "${action}"` }, true);
      }

      if (name === "turbo_search") {
        const query = String(args.query || "");
        if (!query) return formatToolResult({ error: "Empty search query" }, true);
        const rawRoots = Array.isArray(args.paths) && args.paths.length > 0 ? args.paths.slice(0, 16) : [args.path];
        const resolvedRoots = rawRoots.map((p) => resolveAndCheck(p, true));
        const maxResults = Math.min(500, Math.max(1, Number(args.max_results) || 100));
        const isRegex = Boolean(args.regex);
        const caseSensitive = Boolean(args.case_sensitive);
        const glob = typeof args.glob === "string" ? args.glob.trim() : "";

        const searchSingle = async (rootPath, limit) => {
          const searchOpts = { rootPath, query, isRegex, caseSensitive, glob, maxResults: limit, policy, platform, signal };
          let res = null;
          if (hasRipgrep()) {
            try { res = await execRipgrep(searchOpts); } catch {}
          }
          if (!res && !isRegex && !glob) {
            try {
              const rustRes = await searchWithNativeRust({ rootPath, query, caseSensitive, maxResults: limit });
              if (rustRes) {
                rustRes.matches = rustRes.matches.filter((m) => !isProtectedOrOutside(m.file, policy, platform));
                res = rustRes;
              }
            } catch {}
          }
          if (!res) res = await execNativeAsyncSearch(searchOpts);
          return res;
        };

        const perRootResults = await runPool(resolvedRoots, 8, (r) => searchSingle(r, maxResults));
        const mergedMatches = [];
        let anyTruncated = false;
        const engines = new Set();
        for (const r of perRootResults) {
          if (r.engine) engines.add(r.engine);
          if (r.truncated) anyTruncated = true;
          for (const m of r.matches || []) {
            if (mergedMatches.length >= maxResults) { anyTruncated = true; break; }
            mergedMatches.push(m);
          }
          if (mergedMatches.length >= maxResults) break;
        }
        const primaryRoot = resolvedRoots[0];
        const engine = engines.size === 1 ? [...engines][0] : [...engines].join("+") || "native-async";
        const compactLines = mergedMatches.map((m) => `${resolvedRoots.length === 1 ? (path.relative(primaryRoot, m.file) || m.file) : m.file}:${m.line}: ${m.text}`);
        const header = `[${engine}] ${mergedMatches.length} match(es) in ${Date.now() - started}ms${anyTruncated ? " (truncated)" : ""}`;
        return formatToolResult({
          engine,
          root: primaryRoot,
          ...(resolvedRoots.length > 1 ? { roots: resolvedRoots } : {}),
          query,
          matchCount: mergedMatches.length,
          truncated: anyTruncated,
          elapsedMs: Date.now() - started,
          matches: mergedMatches
        }, false, compactLines.length ? `${header}\n${compactLines.join("\n")}` : header);
      }

      if (name === "turbo_locate") {
        const idxRes = await getIndex().locate(args.query || "", {
          pathPrefix: args.path_prefix || "",
          maxResults: Math.min(200, Math.max(1, Number(args.max_results) || 30))
        });
        const truncNote = idxRes.truncated ? " [TRUNCATED: index hit cap; use turbo_search if expected file is missing]" : "";
        const compact = `[${idxRes.engine} ${idxRes.elapsedUs}µs] ${idxRes.matches.length}/${idxRes.totalIndexedFiles} file(s)${truncNote}\n` + idxRes.matches.map((m) => m.path).join("\n");
        return formatToolResult(idxRes, false, compact);
      }

      if (name === "turbo_symbol") {
        const symRes = await getIndex().findSymbols({
          query: args.query || "", kind: args.kind || "", pathPrefix: args.path_prefix || "",
          maxResults: Math.min(200, Math.max(1, Number(args.max_results) || 50))
        });
        const truncNote = symRes.truncated ? " [TRUNCATED: index hit cap; use turbo_search if expected symbol is missing]" : "";
        const compact = `[${symRes.engine} ${symRes.elapsedUs}µs] ${symRes.symbols.length}/${symRes.totalIndexedSymbols} symbol(s)${truncNote}\n` + symRes.symbols.map((s) => `${s.file}:${s.line} [${s.kind}] ${s.name}`).join("\n");
        return formatToolResult(symRes, false, compact);
      }

      if (name === "turbo_tree") {
        const maxDepth = Math.min(8, Math.max(1, Number(args.max_depth) || 3));
        const maxEntries = Math.min(2000, Math.max(1, Number(args.max_entries) || 300));
        const includeHidden = Boolean(args.include_hidden);
        const sizes = Boolean(args.sizes);
        const formatSingle = (t) => `${t.root} (${t.count} entries${t.truncated ? ", truncated" : ""})\n` + t.entries.map((e) => (e.size !== undefined ? `${e.path} (${e.size}B)` : e.path)).join("\n");
        if (Array.isArray(args.paths) && args.paths.length > 0) {
          const targets = args.paths.slice(0, 16);
          const trees = await runPool(targets, 8, async (p) => {
            try { return { ok: true, ...(await runTree({ rootPath: p, maxDepth, maxEntries, includeHidden, sizes, signal })) }; }
            catch (e) { return { ok: false, root: String(p || ""), error: e?.message || "Tree failed", count: 0, truncated: false, entries: [] }; }
          });
          const compact = trees.map((t) => (t.ok ? formatSingle(t) : `${t.root} [ERROR: ${t.error}]`)).join("\n\n");
          const okCount = trees.filter((t) => t.ok).length;
          return formatToolResult({ count: trees.length, okCount, trees, elapsedMs: Date.now() - started }, okCount === 0, compact);
        }
        const tree = await runTree({ rootPath: args.path, maxDepth, maxEntries, includeHidden, sizes, signal });
        return formatToolResult({ ...tree, elapsedMs: Date.now() - started }, false, formatSingle(tree));
      }

      if (name === "turbo_edit") {
        const edits = Array.isArray(args.edits) ? args.edits : [];
        if (edits.length === 0) return formatToolResult({ error: "edits must be a non-empty array" }, true);
        const dryRun = Boolean(args.dry_run);
        const fileBuffers = new Map();
        const fileStats = new Map();

        for (const edit of edits) {
          const resolved = resolveAndCheck(edit.path);
          if (!fileBuffers.has(resolved)) {
            const content = await fsp.readFile(resolved, "utf8");
            fileBuffers.set(resolved, content);
            fileStats.set(resolved, { path: resolved, replacements: 0, beforeLines: content.split(/\r?\n/).length });
          }
          const current = fileBuffers.get(resolved);
          let oldText = String(edit.old_text ?? "");
          let newText = String(edit.new_text ?? "");
          if (!oldText) return formatToolResult({ error: `Empty old_text for ${resolved}` }, true);

          let occurrences = current.split(oldText).length - 1;
          // CRLF smart fallback: if file uses \r\n and LLM sent \n, normalize while preserving CRLF
          if (occurrences === 0 && current.includes("\r\n") && !oldText.includes("\r\n") && oldText.includes("\n")) {
            const crlfOld = oldText.replace(/\n/g, "\r\n");
            const crlfCount = current.split(crlfOld).length - 1;
            if (crlfCount > 0) {
              oldText = crlfOld;
              newText = newText.replace(/\r?\n/g, "\r\n");
              occurrences = crlfCount;
            }
          }
          if (occurrences === 0) {
            const closestMatch = findClosestMatch(current, oldText);
            const hintLine = closestMatch
              ? `\nClosest match in ${resolved} (lines ${closestMatch.startLine}-${closestMatch.endLine}, ${closestMatch.similarity}% similar${closestMatch.hints.length ? `; hints: ${closestMatch.hints.join(", ")}` : ""}):\nDiff: ${closestMatch.charDiff}`
              : "";
            return formatToolResult({
              error: `old_text not found in ${resolved}`,
              ...(closestMatch ? { closestMatch } : {})
            }, true, `old_text not found in ${resolved}${hintLine}`);
          }
          if (typeof edit.expected_replacements === "number" && occurrences !== edit.expected_replacements) {
            return formatToolResult({
              error: `expected_replacements mismatch in ${resolved}: expected ${edit.expected_replacements}, found ${occurrences}`,
              expectedReplacements: edit.expected_replacements,
              actualOccurrences: occurrences
            }, true);
          }
          if (occurrences > 1 && !edit.replace_all && typeof edit.expected_replacements !== "number") {
            return formatToolResult({ error: `old_text matched ${occurrences} times in ${resolved}; make it unique or set replace_all: true` }, true);
          }
          const doReplaceAll = Boolean(edit.replace_all) || (typeof edit.expected_replacements === "number" && edit.expected_replacements > 1);
          fileBuffers.set(resolved, doReplaceAll ? current.split(oldText).join(newText) : current.replace(oldText, newText));
          fileStats.get(resolved).replacements += doReplaceAll ? occurrences : 1;
        }
        if (!dryRun) {
          await runPool([...fileBuffers.entries()], 8, async ([p, c]) => { await fsp.writeFile(p, c, "utf8"); activeIndex?.notifyFileChanged(p).catch(() => {}); });
        }
        const files = [...fileStats.values()].map((st) => ({ path: st.path, replacements: st.replacements, linesDelta: fileBuffers.get(st.path).split(/\r?\n/).length - st.beforeLines }));
        const summary = `${dryRun ? "[DRY-RUN] " : ""}Applied ${edits.length} edit(s) across ${files.length} file(s):\n` + files.map((f) => `- ${f.path}: ${f.replacements} replacement(s), Δ${f.linesDelta >= 0 ? "+" : ""}${f.linesDelta} lines`).join("\n");
        return formatToolResult({ ok: true, dryRun, appliedCount: edits.length, files, elapsedMs: Date.now() - started }, false, summary);
      }

      if (name === "turbo_exec") {
        const command = String(args.command || "").trim();
        if (!command) return formatToolResult({ error: "Empty command" }, true);
        const res = await runShellExecWithPromotion({
          command, cwd: args.cwd,
          pty: Boolean(args.pty),
          cols: Math.min(400, Math.max(20, Number(args.cols) || 120)),
          rows: Math.min(200, Math.max(5, Number(args.rows) || 36)),
          shell: typeof args.shell === "string" ? args.shell : "",
          stripAnsi: Boolean(args.strip_ansi),
          yieldAfterMs: Math.min(55000, Math.max(100, Number(args.yield_after_ms) || defaultYieldAfterMs)),
          timeoutMs: Math.min(3600000, Math.max(100, Number(args.timeout_ms) || 600000)),
          background: Boolean(args.background),
          maxOutputBytes: Math.min(2 * 1024 * 1024, Math.max(1024, Number(args.max_output_bytes) || 256 * 1024)),
          webhookUrl: args.webhook_url ? String(args.webhook_url) : "",
          env: args.env, signal, onChunk, laneId
        });
        return formatToolResult(res, !res.ok, formatExecCompactText(res));
      }

      if (name === "turbo_job") {
        pruneOldJobs();
        const action = String(args.action || "").trim();
        if (action === "list") {
          const allJobs = [...jobs.values()];
          const filtered = laneId && !args.all_lanes
            ? allJobs.filter((j) => !j.laneId || j.laneId === laneId)
            : allJobs;
          const list = filtered.map((j) => ({
            jobId: j.id, ...(j.laneId ? { laneId: j.laneId } : {}), status: j.status, pid: j.pid, exitCode: j.exitCode,
            command: j.command, cwd: j.cwd, elapsedMs: (j.finishedAt || Date.now()) - j.startedAt,
            stdoutBytes: j.stdout.length, stderrBytes: j.stderr.length
          }));
          return formatToolResult({
            ...(laneId ? { laneId } : {}),
            count: list.length,
            totalActiveJobs: allJobs.filter((j) => j.status === "running").length,
            jobs: list
          });
        }
        if (action === "kill_pid") {
          const targetPid = Number(args.pid);
          if (!Number.isInteger(targetPid) || targetPid <= 1) return formatToolResult({ error: "kill_pid requires an integer pid > 1" }, true);
          if (targetPid === process.pid) return formatToolResult({ error: "Refused to kill the active PCC connector process via kill_pid" }, true);
          const sig = String(args.signal || "SIGTERM").trim().toUpperCase();
          try {
            process.kill(targetPid, sig);
            return formatToolResult({ ok: true, action: "kill_pid", pid: targetPid, signal: sig });
          } catch (e) {
            return formatToolResult({ ok: false, action: "kill_pid", pid: targetPid, signal: sig, error: e?.message || "Failed to signal process" }, true);
          }
        }
        const jobId = String(args.job_id || "").trim();
        const job = jobs.get(jobId);
        if (!job) return formatToolResult({ error: `Unknown job_id "${jobId}"` }, true);
        if (action === "interact") {
          if (job.status !== "running" || !job.child?.stdin?.writable) return formatToolResult({ error: `Job "${jobId}" is not accepting stdin (status=${job.status})` }, true);
          const interactStarted = Date.now();
          const beforeOut = job.stdout.length;
          const beforeErr = job.stderr.length;
          const text = String(args.input ?? "");
          if (text) job.child.stdin.write(text);
          const waitMs = Math.min(50000, Math.max(100, Number(args.wait_ms) || 10000));
          const idleMs = Math.min(5000, Math.max(50, Number(args.idle_ms) || 250));
          let expectRe = null;
          if (args.expect) {
            try { expectRe = new RegExp(String(args.expect), "m"); } catch (e) { return formatToolResult({ error: `Invalid expect regex: ${e.message}` }, true); }
          }
          const strip = args.strip_ansi !== undefined ? Boolean(args.strip_ansi) : Boolean(job.pty);
          let matchedExpect = false;
          let ready = false;
          await new Promise((resolve) => {
            let settled = false;
            let idleTimer = null;
            const finish = (isReady = false) => {
              if (settled) return;
              settled = true;
              ready = isReady;
              clearTimeout(maxTimer);
              if (idleTimer) clearTimeout(idleTimer);
              if (signal) signal.removeEventListener("abort", onAbort);
              job.dataWaiters.delete(onData);
              resolve();
            };
            const onAbort = () => finish(false);
            const onData = () => {
              if (job.status !== "running") return finish(true);
              const delta = strip ? stripAnsiCodes(job.stdout.slice(beforeOut)) : job.stdout.slice(beforeOut);
              if (expectRe && expectRe.test(delta)) {
                matchedExpect = true;
                return finish(true);
              }
              if (!expectRe && (job.stdout.length > beforeOut || job.stderr.length > beforeErr)) {
                if (idleTimer) clearTimeout(idleTimer);
                idleTimer = setTimeout(() => finish(true), idleMs);
              }
            };
            const maxTimer = setTimeout(() => finish(job.stdout.length > beforeOut || job.stderr.length > beforeErr), waitMs);
            if (signal) { if (signal.aborted) return finish(false); signal.addEventListener("abort", onAbort, { once: true }); }
            job.dataWaiters.add(onData);
            if (job.status !== "running") finish(true);
          });
          const rawDeltaOut = job.stdout.slice(beforeOut);
          const rawDeltaErr = job.stderr.slice(beforeErr);
          const outDelta = strip ? stripAnsiCodes(rawDeltaOut) : rawDeltaOut;
          const errDelta = strip ? stripAnsiCodes(rawDeltaErr) : rawDeltaErr;
          const payload = {
            ok: job.status === "running" || job.exitCode === 0,
            jobId: job.id,
            ...(job.pty ? { pty: true } : {}),
            status: job.status,
            exitCode: job.exitCode,
            ready,
            ...(expectRe ? { matchedExpect } : {}),
            output: outDelta,
            ...(errDelta ? { stderr: errDelta } : {}),
            offset: job.stdout.length,
            durationMs: Date.now() - interactStarted
          };
          return formatToolResult(payload, !payload.ok, outDelta || errDelta || `[${job.status} offset=${job.stdout.length} ready=${ready}]`);
        }
        if (action === "kill") {
          job.aborted = true; job.status = "killed"; job.finishedAt = Date.now();
          if (job.hardTimer) { clearTimeout(job.hardTimer); job.hardTimer = null; }
          killProcessTree(job.child, platform);
          for (const fn of [...job.waiters]) { job.waiters.delete(fn); fn(); }
          return formatToolResult({ ok: true, jobId, status: "killed", pid: job.pid });
        }
        if (action === "input") {
          if (job.status !== "running" || !job.child?.stdin?.writable) return formatToolResult({ error: `Job "${jobId}" is not accepting stdin (status=${job.status})` }, true);
          const text = String(args.input ?? "");
          job.child.stdin.write(text);
          return formatToolResult({ ok: true, jobId, bytesWritten: Buffer.byteLength(text, "utf8") });
        }
        if (action === "subscribe") {
          const webhookUrl = validateWebhookUrl(args.webhook_url);
          if (!webhookUrl) return formatToolResult({ error: "subscribe requires a valid http(s) webhook_url" }, true);
          if (!job.webhooks) job.webhooks = new Set();
          job.webhooks.add(webhookUrl);
          if (job.status !== "running") dispatchJobWebhooks(job);
          return formatToolResult({ ok: true, jobId, status: job.status, exitCode: job.exitCode, subscribed: true, webhookUrl });
        }
        if (action === "wait" && job.status === "running") {
          const waitMs = Math.min(50000, Math.max(100, Number(args.wait_ms) || 20000));
          await new Promise((resolve) => {
            if (job.status !== "running") return resolve();
            let doneFlag = false;
            const done = () => { if (doneFlag) return; doneFlag = true; clearTimeout(t); if (signal) signal.removeEventListener("abort", done); job.waiters.delete(done); resolve(); };
            const t = setTimeout(done, waitMs);
            if (signal) { if (signal.aborted) done(); else signal.addEventListener("abort", done, { once: true }); }
            job.waiters.add(done);
          });
        }
        const offset = Math.max(0, Number(args.offset) || 0);
        const maxLen = typeof args.length === "number" && args.length > 0 ? Math.min(524288, Math.floor(args.length)) : 0;
        const strip = Boolean(args.strip_ansi);
        const sliceStream = (s) => {
          const part = offset > 0 ? s.slice(offset) : s;
          const bounded = maxLen > 0 ? part.slice(0, maxLen) : part;
          return strip ? stripAnsiCodes(bounded) : bounded;
        };
        const payload = {
          ok: job.status === "running" || job.exitCode === 0, jobId: job.id, ...(job.pty ? { pty: true } : {}), status: job.status, pid: job.pid, exitCode: job.exitCode,
          stdout: sliceStream(job.stdout), stderr: sliceStream(job.stderr),
          stdoutLength: job.stdout.length, stderrLength: job.stderr.length, truncated: job.truncated, durationMs: (job.finishedAt || Date.now()) - job.startedAt
        };
        return formatToolResult(payload, !payload.ok, formatExecCompactText(payload));
      }

      if (name === "turbo_file_transfer") {
        pruneFileTransfers();
        const action = String(args.action || "").trim().toLowerCase();
        const target = resolveAndCheck(args.path);
        const ttlSec = Math.min(3600, Math.max(30, Number(args.ttl_sec) || 300));
        const expiresAt = Date.now() + ttlSec * 1000;
        if (action === "prepare_download") {
          const st = await fsp.stat(target);
          if (!st.isFile()) return formatToolResult({ error: `Not a regular file: ${target}` }, true);
          const { sha256, size } = await computeFileSha256(target);
          const maxInline = Math.min(2 * 1024 * 1024, Math.max(1024, Number(args.max_inline_bytes) || 262144));
          if (!args.out_of_band && size <= maxInline) {
            const data = (await fsp.readFile(target)).toString("base64");
            return formatToolResult({ ok: true, mode: "inline", path: target, filename: path.basename(target), size, sha256, encoding: "base64", data, elapsedMs: Date.now() - started });
          }
          const token = `dl_${crypto.randomBytes(16).toString("hex")}`;
          fileTransfers.set(token, { kind: "download", path: target, filename: path.basename(target), size, sha256, expiresAt });
          const downloadUrl = publicBaseUrl ? `${publicBaseUrl.replace(/\/+$/, "")}/pcc/files/${token}` : null;
          return formatToolResult({
            ok: true, mode: "out_of_band", path: target, filename: path.basename(target), size, sha256,
            downloadTarget: { ...(downloadUrl ? { url: downloadUrl } : {}), method: "GET", token, sha256, size, filename: path.basename(target), expiresAt: new Date(expiresAt).toISOString() },
            elapsedMs: Date.now() - started
          });
        }
        if (action === "prepare_upload") {
          const maxBytes = Math.min(512 * 1024 * 1024, Math.max(1024, Number(args.max_bytes) || 100 * 1024 * 1024));
          const token = `ul_${crypto.randomBytes(16).toString("hex")}`;
          const requestState = crypto.randomBytes(12).toString("hex");
          fileTransfers.set(token, { kind: "upload", path: target, maxBytes, requestState, expiresAt });
          const uploadUrl = publicBaseUrl ? `${publicBaseUrl.replace(/\/+$/, "")}/pcc/files/${token}` : null;
          return formatToolResult({
            ok: true, resultType: "upload_required", path: target, maxBytes,
            uploadTarget: { ...(uploadUrl ? { url: uploadUrl } : {}), method: "PUT", token, requestState, maxBytes, expiresAt: new Date(expiresAt).toISOString() },
            elapsedMs: Date.now() - started
          });
        }
        if (action === "verify_upload") {
          const st = await fsp.stat(target);
          if (!st.isFile()) return formatToolResult({ error: `Not a regular file: ${target}` }, true);
          const { sha256, size } = await computeFileSha256(target);
          const expected = String(args.expected_sha256 || "").trim().toLowerCase();
          const matched = expected ? sha256 === expected : true;
          return formatToolResult({ ok: matched, path: target, size, sha256, ...(expected ? { expectedSha256: expected, matched } : {}), elapsedMs: Date.now() - started }, !matched);
        }
        return formatToolResult({ error: `Unknown turbo_file_transfer action "${action}"` }, true);
      }

      if (name === "turbo_sysinfo") {
        const nets = {};
        for (const [iface, list] of Object.entries(os.networkInterfaces() || {})) {
          const addrs = (list || []).filter((n) => !n.internal).map((n) => n.address);
          if (addrs.length) nets[iface] = addrs;
        }
        const info = {
          hostname: os.hostname(), platform: process.platform, arch: process.arch, release: os.release(),
          cwd: defaultWorkDir(), nodeVersion: process.version, cpuCount: os.cpus().length, loadAvg: os.loadavg(),
          memoryMB: { total: Math.round(os.totalmem() / 1048576), free: Math.round(os.freemem() / 1048576), used: Math.round((os.totalmem() - os.freemem()) / 1048576) },
          uptimeSec: Math.round(os.uptime()), activeJobs: [...jobs.values()].filter((j) => j.status === "running").length,
          ...(laneId ? { laneId } : {}),
          ripgrepAvailable: hasRipgrep(), network: nets
        };
        if (args.include_disk !== false && platform !== "win32") {
          const df = spawnSync("df", ["-h", "/"], { encoding: "utf8", timeout: 2000 });
          if (!df.error && df.status === 0) info.diskRoot = df.stdout.trim().split(/\r?\n/).slice(-1)[0];
        }
        if (args.include_gpu) {
          info.gpu = probeGpuTelemetry(platform);
        }
        if (args.include_processes) {
          info.processes = await listSystemProcesses({ platform, filter: args.process_filter, limit: args.process_limit });
        }
        if (args.include_history && typeof getHistory === "function") {
          info.recentHistory = getHistory(Math.min(200, Math.max(1, Number(args.history_limit) || 30)));
        }
        if (activeIndex) {
          info.index = activeIndex.getStats();
        }
        info.elapsedMs = Date.now() - started;
        return formatToolResult(info);
      }

      if (name === "turbo_git") {
        const repoDir = resolveAndCheck(args.path, true);
        const action = String(args.action || "status").toLowerCase();
        const maxLines = Math.min(500, Math.max(1, Number(args.max_lines) || 120));
        let gitArgs;
        if (action === "status") gitArgs = ["status", "--short", "--branch"];
        else if (action === "diff") gitArgs = args.stat_only ? ["diff", "--stat"] : ["diff", "--no-color"];
        else if (action === "log") gitArgs = ["log", `-n`, String(Math.min(50, maxLines)), "--oneline"];
        else return formatToolResult({ error: `Unknown turbo_git action "${action}"` }, true);
        const out = await new Promise((resolve) => {
          execFile("git", gitArgs, { cwd: repoDir, encoding: "utf8", timeout: 4000, maxBuffer: 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => {
            if (err) resolve({ ok: false, exitCode: typeof err.code === "number" ? err.code : 1, stdout: stdout || "", stderr: stderr || err.message });
            else resolve({ ok: true, exitCode: 0, stdout: stdout || "", stderr: stderr || "" });
          });
        });
        const rawLines = (out.stdout || out.stderr || "").trimEnd().split(/\r?\n/).filter((l, idx, arr) => !(arr.length === 1 && l === ""));
        const truncated = rawLines.length > maxLines;
        const text = rawLines.slice(0, maxLines).join("\n") || "(clean)";
        return formatToolResult({ ok: out.ok, action, path: repoDir, lineCount: rawLines.length, truncated, output: text, elapsedMs: Date.now() - started }, !out.ok, `[git ${action} ${repoDir}${truncated ? ", truncated" : ""}]\n${text}`);
      }

      if (name === "turbo_screenshot") {
        const mode = String(args.mode || "screen").toLowerCase() === "window" ? "window" : "screen";
        const maxBytes = Math.min(MAX_IMAGE_BYTES, Math.max(65536, Number(args.max_bytes) || 1572864));
        const tmpBase = path.join(os.tmpdir(), `pcc-shot-${process.pid}-${Date.now()}-${crypto.randomBytes(3).toString("hex")}`);
        const pngOut = `${tmpBase}.png`;
        const jpgOut = `${tmpBase}.jpg`;
        const runCmd = (cmd, cmdArgs, extraEnv = {}) => new Promise((resolve) => {
          execFile(cmd, cmdArgs, { env: { ...process.env, ...extraEnv }, timeout: 8000, windowsHide: true }, (err, _stdout, stderr) => {
            resolve({ ok: !err, err: err?.code || err?.message || "", stderr: String(stderr || "").trim() });
          });
        });
        try {
          let captured = false;
          let toolUsed = "";
          const tried = [];
          if (platform === "darwin") {
            const r = await runCmd("screencapture", mode === "window" ? ["-x", "-w", pngOut] : ["-x", pngOut]);
            tried.push(`screencapture:${r.ok ? "ok" : r.err}`);
            if (r.ok && fs.existsSync(pngOut)) { captured = true; toolUsed = "screencapture"; }
          } else if (platform === "win32") {
            const ps = `Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $b=[System.Windows.Forms.SystemInformation]::VirtualScreen; $bmp=New-Object System.Drawing.Bitmap($b.Width,$b.Height); $g=[System.Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Left,$b.Top,0,0,$bmp.Size); $bmp.Save('${pngOut.replace(/'/g, "''")}',[System.Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()`;
            const r = await runCmd("powershell.exe", ["-NoProfile", "-Command", ps]);
            tried.push(`powershell:${r.ok ? "ok" : r.err}`);
            if (r.ok && fs.existsSync(pngOut)) { captured = true; toolUsed = "powershell"; }
          } else {
            const dispEnv = { DISPLAY: String(args.display || process.env.DISPLAY || ":0") };
            const candidates = process.env.WAYLAND_DISPLAY
              ? [
                  ["grim", [pngOut]],
                  ["spectacle", mode === "window" ? ["-b", "-n", "-a", "-o", pngOut] : ["-b", "-n", "-f", "-o", pngOut]],
                  ["gnome-screenshot", mode === "window" ? ["-w", "-f", pngOut] : ["-f", pngOut]]
                ]
              : [
                  ["scrot", mode === "window" ? ["-u", "-o", pngOut] : ["-o", pngOut]],
                  ["xfce4-screenshooter", mode === "window" ? ["-w", "-s", pngOut] : ["-f", "-s", pngOut]],
                  ["import", mode === "window" ? ["-window", "root", pngOut] : ["-window", "root", pngOut]],
                  ["gnome-screenshot", mode === "window" ? ["-w", "-f", pngOut] : ["-f", pngOut]],
                  ["spectacle", mode === "window" ? ["-b", "-n", "-a", "-o", pngOut] : ["-b", "-n", "-f", "-o", pngOut]]
                ];
            for (const [cmd, cArgs] of candidates) {
              const r = await runCmd(cmd, cArgs, dispEnv);
              tried.push(`${cmd}:${r.ok ? "ok" : r.err}`);
              if (r.ok && fs.existsSync(pngOut) && fs.statSync(pngOut).size > 0) { captured = true; toolUsed = cmd; break; }
            }
          }
          if (!captured) {
            return formatToolResult({ ok: false, error: `Screenshot failed (tried: ${tried.join(", ")})`, elapsedMs: Date.now() - started }, true);
          }
          let finalBuf = await fsp.readFile(pngOut);
          let mimeType = "image/png";
          let compressed = false;
          if (finalBuf.length > maxBytes) {
            const conv = platform === "darwin"
              ? await runCmd("sips", ["-s", "format", "jpeg", "-s", "formatOptions", "75", "-Z", "1600", pngOut, "--out", jpgOut])
              : await runCmd("ffmpeg", ["-y", "-i", pngOut, "-vf", "scale='min(1600,iw)':-1", "-q:v", "5", jpgOut]);
            if (conv.ok && fs.existsSync(jpgOut)) {
              const jBuf = await fsp.readFile(jpgOut);
              if (jBuf.length > 0 && jBuf.length < finalBuf.length) { finalBuf = jBuf; mimeType = "image/jpeg"; compressed = true; }
            } else if (platform !== "darwin") {
              const magick = await runCmd("convert", [pngOut, "-resize", "1600x1600>", "-quality", "75", jpgOut]);
              if (magick.ok && fs.existsSync(jpgOut)) {
                const jBuf = await fsp.readFile(jpgOut);
                if (jBuf.length > 0 && jBuf.length < finalBuf.length) { finalBuf = jBuf; mimeType = "image/jpeg"; compressed = true; }
              }
            }
          }
          if (finalBuf.length > MAX_IMAGE_BYTES) {
            return formatToolResult({ ok: false, error: `Captured screenshot (${finalBuf.length} bytes) exceeds ${MAX_IMAGE_BYTES} byte limit`, elapsedMs: Date.now() - started }, true);
          }
          const res = formatToolResult(
            { ok: true, mode, tool: toolUsed, mimeType, bytes: finalBuf.length, compressed, elapsedMs: Date.now() - started },
            false,
            `[Screenshot captured via ${toolUsed} (${mode}, ${mimeType}, ${finalBuf.length} bytes${compressed ? ", compressed" : ""})]`
          );
          res.content.push({ type: "image", data: finalBuf.toString("base64"), mimeType });
          return res;
        } finally {
          try { fs.rmSync(pngOut, { force: true }); } catch {}
          try { fs.rmSync(jpgOut, { force: true }); } catch {}
        }
      }

      if (name === "turbo_annotate") {
        const action = String(args.action || "show").toLowerCase();
        if (platform === "win32") {
          return formatToolResult({ ok: false, error: "turbo_annotate native click-through HUD currently supports Linux (X11 Rust) and macOS (Cocoa/Metal)", elapsedMs: Date.now() - started }, true);
        }
        const uid = typeof process.getuid === "function" ? process.getuid() : 1000;
        const sockPath = `/tmp/pcc-overlay-${uid}.sock`;
        const sendOverlayIpc = (payloadObj) => new Promise((resolve, reject) => {
          const sock = net.createConnection(sockPath);
          let buf = "";
          let settled = false;
          const timer = setTimeout(() => {
            if (!settled) { settled = true; sock.destroy(); reject(new Error("overlay IPC timeout")); }
          }, 2500);
          sock.on("connect", () => {
            sock.write(JSON.stringify(payloadObj) + "\n");
          });
          sock.on("data", (chunk) => {
            buf += chunk.toString("utf8");
            const nl = buf.indexOf("\n");
            if (nl !== -1 && !settled) {
              settled = true; clearTimeout(timer); sock.end();
              try { resolve(JSON.parse(buf.slice(0, nl))); } catch { resolve({ ok: true, raw: buf.slice(0, nl) }); }
            }
          });
          sock.on("error", (err) => {
            if (!settled) { settled = true; clearTimeout(timer); reject(err); }
          });
          sock.on("close", () => {
            if (!settled) {
              settled = true; clearTimeout(timer);
              if (buf.trim()) {
                try { resolve(JSON.parse(buf.trim())); } catch { resolve({ ok: true, raw: buf.trim() }); }
              } else {
                reject(new Error("overlay socket closed without response"));
              }
            }
          });
        });

        const resolveOverlayBin = () => {
          const here = path.dirname(fileURLToPath(import.meta.url));
          const repoRoot = path.resolve(here, "..");
          const configBin = path.join(os.homedir(), ".config", "private-desktop-mcp", "bin");
          const candidates = platform === "darwin"
            ? [
                path.join(configBin, "pcc-overlay-macos"),
                path.join(repoRoot, "native", "pcc-overlay-macos", "pcc-overlay-macos"),
                "/usr/local/bin/pcc-overlay-macos"
              ]
            : [
                path.join(configBin, "pcc-overlay"),
                path.join(repoRoot, "native", "pcc-overlay", "target", "release", "pcc-overlay"),
                "/usr/local/bin/pcc-overlay"
              ];
          return candidates.find((p) => { try { fs.accessSync(p, fs.constants.X_OK); return true; } catch { return false; } }) || null;
        };

        const payload = {
          action,
          ...(Array.isArray(args.items) ? { items: args.items } : {}),
          ...(args.duration_ms !== undefined ? { duration_ms: Number(args.duration_ms) } : {}),
          ...(args.clear_existing !== undefined ? { clear_existing: Boolean(args.clear_existing) } : {})
        };

        try {
          const resp = await sendOverlayIpc(payload);
          return formatToolResult({ ...resp, elapsedMs: Date.now() - started }, !resp?.ok, `[overlay ${action}] ${JSON.stringify(resp)}`);
        } catch {
          if (action === "clear" || action === "stop") {
            return formatToolResult({ ok: true, action, running: false, activeCount: 0, elapsedMs: Date.now() - started }, false, `[overlay ${action}] daemon not running`);
          }
          const binPath = resolveOverlayBin();
          if (!binPath) {
            const hint = platform === "darwin"
              ? "clang -fobjc-arc -O2 -framework Cocoa -framework QuartzCore native/pcc-overlay-macos/pcc-overlay.m -o ~/.config/private-desktop-mcp/bin/pcc-overlay-macos"
              : "npm run build:overlay";
            return formatToolResult({ ok: false, error: `Overlay binary not built yet. Build with: ${hint}`, elapsedMs: Date.now() - started }, true);
          }
          const env = { ...process.env };
          if (platform !== "darwin") env.DISPLAY = String(args.display || process.env.DISPLAY || ":0");
          const child = spawn(binPath, ["--daemon"], { detached: true, stdio: "ignore", env });
          child.unref();
          for (let i = 0; i < 20; i++) {
            await new Promise((r) => setTimeout(r, 40));
            try {
              const resp = await sendOverlayIpc(payload);
              return formatToolResult({ ...resp, spawned: true, elapsedMs: Date.now() - started }, !resp?.ok, `[overlay ${action} (spawned)] ${JSON.stringify(resp)}`);
            } catch {}
          }
          return formatToolResult({ ok: false, error: `Started overlay daemon (${binPath}) but IPC socket ${sockPath} did not respond`, elapsedMs: Date.now() - started }, true);
        }
      }

      if (name === "turbo_batch" || name === "turbo_read_batch") {
        const readOnlyStrict = name === "turbo_read_batch";
        const calls = Array.isArray(args.calls) ? args.calls : [];
        if (calls.length === 0) return formatToolResult({ error: "calls must be a non-empty array" }, true);
        const sequential = !readOnlyStrict && Boolean(args.sequential);
        const stopOnError = typeof args.stop_on_error === "boolean"
          ? args.stop_on_error
          : (typeof args.continue_on_error === "boolean" ? !args.continue_on_error : sequential);
        const summaryPieces = new Array(calls.length);
        const forwardedImages = [];
        const runItem = async (sub, index) => {
          const subStart = Date.now();
          const subTool = String(sub?.tool || sub?.name || "");
          const subArgs = sub?.arguments && typeof sub.arguments === "object" ? sub.arguments : {};
          if (!subTool || subTool === "turbo_batch" || subTool === "turbo_read_batch") {
            summaryPieces[index] = `[#${index} ${subTool} ERR 0ms]\nInvalid or nested batch tool`;
            return { index, tool: subTool, ok: false, error: "Invalid or nested batch tool", elapsedMs: 0 };
          }
          if (readOnlyStrict && !isCallPermittedUnderReadOnlyLock(subTool, subArgs, 0)) {
            const errMsg = `Blocked by turbo_read_batch: "${subTool}" is not a read-only tool; use turbo_batch for mutating operations.`;
            summaryPieces[index] = `[#${index} ${subTool} ERR 0ms]\n${errMsg}`;
            return { index, tool: subTool, ok: false, error: errMsg, elapsedMs: 0 };
          }
          try {
            if (canHandleTool(subTool, subArgs)) {
              const res = await executeTool(subTool, subArgs, { signal, laneId });
              const txt = res.content?.[0]?.text || "";
              for (const blk of res.content || []) {
                if (blk?.type === "image" && blk.data && blk.mimeType) forwardedImages.push(blk);
              }
              const ms = Date.now() - subStart;
              summaryPieces[index] = `[#${index} ${subTool} ${res.isError ? "ERR" : "OK"} ${ms}ms]\n${txt}`;
              // Avoid duplicating huge text when structuredContent already holds the structured payload
              return {
                index, tool: subTool, ok: !res.isError, elapsedMs: ms,
                ...(res.structuredContent !== undefined ? { structuredContent: res.structuredContent } : { text: txt })
              };
            }
            if (typeof fallbackForwarder === "function") {
              const fb = await fallbackForwarder({ tool: subTool, arguments: subArgs, signal });
              const ms = Date.now() - subStart;
              summaryPieces[index] = `[#${index} ${subTool} ${fb.ok ? "OK" : "ERR"} ${ms}ms]\n${fb.text || fb.error || ""}`;
              return { index, tool: subTool, ...fb, elapsedMs: ms };
            }
            const errMsg = `Tool "${subTool}" unavailable (use turbo_* tools or start with --with-dc)`;
            summaryPieces[index] = `[#${index} ${subTool} ERR 0ms]\n${errMsg}`;
            return { index, tool: subTool, ok: false, error: errMsg, elapsedMs: Date.now() - subStart };
          } catch (e) {
            const errMsg = e?.message || "Sub-call failed";
            summaryPieces[index] = `[#${index} ${subTool} ERR ${Date.now() - subStart}ms]\n${errMsg}`;
            return { index, tool: subTool, ok: false, error: errMsg, elapsedMs: Date.now() - subStart };
          }
        };

        let results;
        let stoppedEarly = false;
        let skippedCount = 0;
        if (sequential) {
          results = new Array(calls.length);
          let failedIdx = -1;
          for (let i = 0; i < calls.length; i++) {
            const subTool = String(calls[i]?.tool || calls[i]?.name || "");
            if (failedIdx >= 0) {
              skippedCount++;
              const msg = `Skipped due to earlier failure at step #${failedIdx}`;
              summaryPieces[i] = `[#${i} ${subTool} SKIPPED 0ms]\n${msg}`;
              results[i] = { index: i, tool: subTool, ok: false, skipped: true, error: msg, elapsedMs: 0 };
              continue;
            }
            const r = await runItem(calls[i], i);
            results[i] = r;
            if (!r.ok && stopOnError) {
              stoppedEarly = true;
              failedIdx = i;
            }
          }
        } else {
          results = await runPool(calls, 12, runItem);
        }
        const okCount = results.filter((r) => r.ok).length;
        const batchRes = formatToolResult({
          mode: sequential ? "sequential" : "parallel",
          count: results.length, okCount, errorCount: results.length - okCount,
          ...(sequential ? { skippedCount, stoppedEarly } : {}),
          readOnly: readOnlyStrict, elapsedMs: Date.now() - started, results
        }, okCount === 0 && results.length > 0, summaryPieces.join("\n\n"));
        if (forwardedImages.length > 0) batchRes.content.push(...forwardedImages);
        return batchRes;
      }

      if (name === "turbo_tailnet_peers" && enableTailnetBridge) {
        await tailnetBridgeHub.refreshDiscovery({ force: true });
        const peers = tailnetBridgeHub.getDevicesList().filter((d) => d.source !== "local").map((d) => ({ id: d.id, name: d.name, dnsName: d.dnsName, ipv4: d.ipv4, platform: d.platform, transport: d.transport, online: d.online, clientMode: d.clientMode }));
        return formatToolResult({ onlineCount: peers.filter((p) => p.online).length, peers, elapsedMs: Date.now() - started });
      }

      if (name === "turbo_tailnet_call" && enableTailnetBridge) {
        const peer = String(args.peer || "").trim();
        const tool = String(args.tool || "").trim();
        const subArgs = args.arguments && typeof args.arguments === "object" ? args.arguments : {};
        if (!peer || !tool) return formatToolResult({ error: "Both peer and tool are required" }, true);
        const out = await tailnetBridgeHub.handleMcpRequest({
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: `ts-bridge-${Date.now()}`, method: "tools/call", params: { name: tool, arguments: { ...subArgs, _device: peer } } }),
          actor: "cloud-tailnet-bridge",
          signal
        });
        let parsed = null;
        try { parsed = JSON.parse(out.body || "{}"); } catch {}
        return parsed?.result || formatToolResult({ error: parsed?.error?.message || out.body || `HTTP ${out.status}` }, true);
      }

      if (name === "read_file") {
        const r = await execReadSingleFile(args.path, { offset: typeof args.offset === "number" ? args.offset : null, length: typeof args.length === "number" ? args.length : null, lineNumbers: false });
        return { content: [{ type: "text", text: r.content }], isError: false };
      }

      if (name === "read_multiple_files") {
        const list = Array.isArray(args.paths) ? args.paths : [];
        const res = await runPool(list, 16, async (p) => {
          try { const r = await execReadSingleFile(p, { maxBytes: 256 * 1024 }); return `${r.path}:\n${r.content}`; }
          catch (e) { return `${p}: Error - ${e?.message || e}`; }
        });
        return { content: [{ type: "text", text: res.join("\n---\n") }], isError: false };
      }

      if (name === "list_directory") {
        const dirPath = resolveAndCheck(args.path, true);
        const depth = Math.min(4, Math.max(1, Number(args.depth) || 1));
        if (depth === 1) {
          const dirents = await fsp.readdir(dirPath, { withFileTypes: true });
          const lines = dirents.filter((d) => !isProtectedOrOutside(path.join(dirPath, d.name), policy, platform))
            .sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name))
            .map((d) => `${d.isDirectory() ? "[DIR]" : "[FILE]"} ${d.name}`);
          return { content: [{ type: "text", text: lines.join("\n") }], isError: false };
        }
        const tree = await runTree({ rootPath: dirPath, maxDepth: depth, maxEntries: 500, includeHidden: true, signal });
        return { content: [{ type: "text", text: tree.entries.map((e) => `${e.type === "dir" ? "[DIR]" : "[FILE]"} ${e.path}`).join("\n") }], isError: false };
      }

      if (name === "get_file_info") {
        const target = resolveAndCheck(args.path);
        const st = await fsp.stat(target);
        return formatToolResult({ path: target, size: st.size, isFile: st.isFile(), isDirectory: st.isDirectory(), mode: (st.mode & 0o777).toString(8), created: st.birthtime.toISOString(), modified: st.mtime.toISOString(), accessed: st.atime.toISOString() });
      }

      return formatToolResult({ error: `Unsupported native tool "${name}"` }, true);
    } catch (err) {
      return formatToolResult({ error: String(err?.message || err), elapsedMs: Date.now() - started }, true);
    }
  }

  return {
    getAdvertisedTools, canHandleTool, executeTool, shutdown, enableTailnetBridge,
    getIndexStats: () => activeIndex?.getStats() || null,
    getFileTransferRegistry: () => ({
      get: (token) => { pruneFileTransfers(); return fileTransfers.get(token) || null; },
      consume: (token) => { pruneFileTransfers(); const rec = fileTransfers.get(token) || null; if (rec) fileTransfers.delete(token); return rec; }
    }),
    setPublicBaseUrl: (u) => { publicBaseUrl = String(u || "").replace(/\/+$/, ""); }
  };
}
