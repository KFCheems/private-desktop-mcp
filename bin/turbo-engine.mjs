import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { isPathInside } from "./policy.mjs";

const SKIP_DIRS = new Set([".git", "node_modules", ".next", ".nuxt", ".venv", "__pycache__", "target", ".cache"]);
const BINARY_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar",
  ".exe", ".dll", ".so", ".dylib", ".wasm", ".bin", ".mp3", ".mp4", ".mov", ".avi", ".woff", ".woff2", ".ttf",
  ".xlsx", ".xls", ".docx", ".pptx", ".sqlite", ".db"
]);

const MAX_WRITE_BYTES = 8 * 1024 * 1024;
const MAX_ACTIVE_JOBS = 16;
const MAX_JOB_BUFFER_BYTES = 512 * 1024;
const JOB_RETENTION_MS = 30 * 60 * 1000;
const DEFAULT_YIELD_AFTER_MS = 25000; // Safely below Cloudflare 75s & Gemini Web tool timeout

export const TURBO_TOOLS = [
  {
    name: "turbo_batch",
    description:
      "Execute up to 32 local tool calls concurrently in ONE MCP round-trip (10x-50x faster than sequential calls). Always batch multi-file reads, searches, and checks together.",
    inputSchema: {
      type: "object",
      properties: {
        calls: {
          type: "array",
          minItems: 1,
          maxItems: 32,
          items: {
            type: "object",
            properties: {
              tool: { type: "string", description: "Tool name to execute" },
              arguments: { type: "object", description: "Arguments object" }
            },
            required: ["tool"]
          }
        },
        continue_on_error: { type: "boolean", description: "Continue remaining calls if one fails (default true)" }
      },
      required: ["calls"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false }
  },
  {
    name: "turbo_read_files",
    description:
      "Zero-hop parallel multi-file reader with optional per-file line slicing and byte budget. Reads 10+ files in ~1ms in a single round-trip.",
    inputSchema: {
      type: "object",
      properties: {
        paths: {
          type: "array",
          minItems: 1,
          maxItems: 64,
          description: "Array of file paths or { path, start_line, end_line } slice objects",
          items: {
            oneOf: [
              { type: "string" },
              {
                type: "object",
                properties: {
                  path: { type: "string" },
                  start_line: { type: "integer", minimum: 1 },
                  end_line: { type: "integer", minimum: 1 }
                },
                required: ["path"]
              }
            ]
          }
        },
        line_numbers: { type: "boolean", description: "Prefix lines with 1-based line numbers (default true)" },
        max_total_bytes: { type: "integer", minimum: 1024, maximum: 4194304, description: "Max combined UTF-8 bytes (default 524288)" }
      },
      required: ["paths"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "turbo_write_file",
    description:
      "Create, overwrite, or append a local text file in-process (auto-creates parent directories). Prefer turbo_edit for targeted patches to existing files.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Target file path" },
        content: { type: "string", description: "Full text content to write or append" },
        append: { type: "boolean", description: "Append instead of overwriting (default false)" },
        create_dirs: { type: "boolean", description: "Auto-create missing parent directories (default true)" }
      },
      required: ["path", "content"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "turbo_edit",
    description:
      "Atomic multi-hunk / multi-file exact search-and-replace editor with all-or-nothing pre-validation and optional dry_run preview.",
    inputSchema: {
      type: "object",
      properties: {
        edits: {
          type: "array",
          minItems: 1,
          maxItems: 50,
          items: {
            type: "object",
            properties: {
              path: { type: "string", description: "Target file path" },
              old_text: { type: "string", description: "Exact existing text to replace" },
              new_text: { type: "string", description: "Replacement text" },
              replace_all: { type: "boolean", description: "Replace every occurrence instead of requiring unique match (default false)" }
            },
            required: ["path", "old_text", "new_text"]
          }
        },
        dry_run: { type: "boolean", description: "Validate and preview changes without modifying files (default false)" }
      },
      required: ["edits"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false }
  },
  {
    name: "turbo_fs",
    description:
      "Fast native filesystem operations: mkdir, move, copy, delete (refuses filesystem root/home deletion), or stat.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["mkdir", "move", "copy", "delete", "stat"], description: "Filesystem operation" },
        path: { type: "string", description: "Target path (for mkdir, delete, stat)" },
        source: { type: "string", description: "Source path (for move, copy)" },
        destination: { type: "string", description: "Destination path (for move, copy)" },
        recursive: { type: "boolean", description: "Recursive delete/copy (default true for copy, false for delete)" }
      },
      required: ["action"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false }
  },
  {
    name: "turbo_search",
    description:
      "Ripgrep-accelerated (with parallel async fallback) single-round-trip text/regex search across a directory, automatically skipping .git and node_modules.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Root directory or file path to search" },
        query: { type: "string", description: "Literal substring or regex pattern to search for" },
        regex: { type: "boolean", description: "Treat query as regular expression (default false)" },
        case_sensitive: { type: "boolean", description: "Case-sensitive search (default false)" },
        glob: { type: "string", description: "Optional filename glob filter (e.g. '*.ts', '*.mjs')" },
        max_results: { type: "integer", minimum: 1, maximum: 500, description: "Max matching lines to return (default 100)" }
      },
      required: ["path", "query"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "turbo_tree",
    description:
      "Ultra-fast parallel directory tree snapshot in one round-trip (skips .git and node_modules by default).",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Directory path to inspect" },
        max_depth: { type: "integer", minimum: 1, maximum: 8, description: "Maximum traversal depth (default 3)" },
        max_entries: { type: "integer", minimum: 1, maximum: 2000, description: "Max entries returned (default 300)" },
        include_hidden: { type: "boolean", description: "Include dotfiles/hidden directories (default false)" },
        sizes: { type: "boolean", description: "Include file sizes in bytes (default false)" }
      },
      required: ["path"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "turbo_exec",
    description:
      "Direct shell command execution with smart auto-async promotion: commands finishing within yield_after_ms (default 25s) return immediately in 1 round-trip; longer commands (builds, installs, servers) automatically promote to a background job_id so cloud/Gemini Web requests NEVER time out. Use turbo_job to wait/read/kill.",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command to execute" },
        cwd: { type: "string", description: "Optional working directory (defaults to connector cwd)" },
        yield_after_ms: {
          type: "integer",
          minimum: 100,
          maximum: 55000,
          description: "Auto-promote to background job if still running after this duration (default 25000ms)"
        },
        timeout_ms: {
          type: "integer",
          minimum: 100,
          maximum: 3600000,
          description: "Hard wall-clock timeout to kill the process if it never finishes (default 600000ms = 10m; for short foreground commands when background=false, set e.g. 5000)"
        },
        background: { type: "boolean", description: "Immediately return a job_id without waiting (ideal for dev servers/watchers)" },
        max_output_bytes: { type: "integer", minimum: 1024, maximum: 2097152, description: "Max stdout/stderr capture per stream (default 262144)" },
        env: { type: "object", description: "Optional additional environment variables" }
      },
      required: ["command"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true }
  },
  {
    name: "turbo_job",
    description:
      "Manage running or completed background jobs started by turbo_exec: list jobs, wait up to wait_ms for completion/new output, read output, send stdin input, or kill a job.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["list", "wait", "output", "input", "kill"], description: "Job action" },
        job_id: { type: "string", description: "Target job ID (required for wait, output, input, kill)" },
        wait_ms: { type: "integer", minimum: 100, maximum: 50000, description: "Max ms to wait in 'wait' action (default 20000)" },
        input: { type: "string", description: "Stdin text to write in 'input' action" },
        offset: { type: "integer", minimum: 0, description: "Optional character offset into captured stdout/stderr" }
      },
      required: ["action"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false }
  },
  {
    name: "turbo_sysinfo",
    description:
      "Instant sub-millisecond machine telemetry snapshot: OS, CPU cores/load, RAM, uptime, cwd, network/Tailscale IPs, optional disk usage and GPU stats.",
    inputSchema: {
      type: "object",
      properties: {
        include_disk: { type: "boolean", description: "Include disk usage summary (default true)" },
        include_gpu: { type: "boolean", description: "Probe NVIDIA GPU status via nvidia-smi if present (default false)" }
      },
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  }
];

export const TAILNET_BRIDGE_TOOLS = [
  {
    name: "turbo_tailnet_peers",
    description:
      "List online Tailscale peers running `private-desktop-mcp serve` reachable directly over WireGuard P2P from this bridged machine.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "turbo_tailnet_call",
    description:
      "Forward a tool call directly over encrypted WireGuard P2P to another Tailscale peer running `private-desktop-mcp serve` (bridges Cloud AI to your entire Tailnet).",
    inputSchema: {
      type: "object",
      properties: {
        peer: { type: "string", description: "Target Tailscale peer name, hostname, or node ID" },
        tool: { type: "string", description: "Tool name to execute on the target peer" },
        arguments: { type: "object", description: "Tool arguments object" }
      },
      required: ["peer", "tool"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true }
  }
];

// Standard aliases kept available for legacy Desktop Commander callers when gateway is absent
export const FAST_PATH_STANDARD_TOOLS = [
  {
    name: "read_file",
    description: "Read contents of a local file (zero-hop native fast-path accelerated).",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string" },
        offset: { type: "integer" },
        length: { type: "integer" }
      },
      required: ["path"]
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "read_multiple_files",
    description: "Read multiple local files concurrently (zero-hop native fast-path accelerated).",
    inputSchema: {
      type: "object",
      properties: {
        paths: { type: "array", items: { type: "string" } }
      },
      required: ["paths"]
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "list_directory",
    description: "List directory entries (zero-hop native fast-path accelerated).",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string" },
        depth: { type: "integer" }
      },
      required: ["path"]
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "get_file_info",
    description: "Inspect file metadata, size, permissions, and timestamps (zero-hop native fast-path accelerated).",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string" }
      },
      required: ["path"]
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  }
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

/**
 * Collects a sanitized Turn-0 machine context snapshot (OS, username, cwd, homeDir, shell, gitBranch)
 * so cloud web models like Gemini Web know the workspace immediately without wasting 2-3 discovery turns.
 */
export function collectMachineContext({ cwd = process.cwd(), platform = process.platform } = {}) {
  let username = "";
  let homeDir = "";
  try {
    username = os.userInfo().username || "";
    homeDir = os.homedir() || "";
  } catch {}
  let gitBranch = "";
  try {
    const g = spawnSync("git", ["rev-parse", "--abbrev-ref", "HEAD"], {
      cwd,
      encoding: "utf8",
      timeout: 1000,
      windowsHide: true
    });
    if (!g.error && g.status === 0) gitBranch = String(g.stdout || "").trim().slice(0, 64);
  } catch {}
  return {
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
}

function globToRegex(glob) {
  const escaped = String(glob || "")
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, "i");
}

function isBinaryBuffer(buf) {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function isProtectedOrOutside(candidatePath, policy, platform = process.platform) {
  for (const dir of policy?.protectedDirs || []) {
    if (isPathInside(candidatePath, dir, platform)) return true;
  }
  if (policy?.allowDirs?.length > 0) {
    const allowed = policy.allowDirs.some((root) => isPathInside(candidatePath, root, platform));
    if (!allowed) return true;
  }
  return false;
}

function isDangerousDeleteTarget(targetPath, platform = process.platform) {
  const resolved = path.resolve(String(targetPath));
  const rootPath = path.parse(resolved).root;
  const cmp = (p) => (platform === "win32" ? p.toLowerCase() : p).replace(/[\\/]+$/, "");
  if (cmp(resolved) === cmp(rootPath)) return true;
  try {
    const home = path.resolve(os.homedir());
    if (cmp(resolved) === cmp(home)) return true;
  } catch {}
  return false;
}

async function runPool(items, concurrency, fn) {
  const out = new Array(items.length);
  let idx = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) {
      const current = idx++;
      out[current] = await fn(items[current], current);
    }
  });
  await Promise.all(workers);
  return out;
}

function formatToolResult(payload, isError = false, compactText = null) {
  return {
    content: [
      {
        type: "text",
        text:
          compactText !== null
            ? String(compactText)
            : typeof payload === "string"
              ? payload
              : JSON.stringify(payload)
      }
    ],
    ...(typeof payload === "object" && payload !== null ? { structuredContent: payload } : {}),
    isError
  };
}

function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function appendBounded(buf, chunk, maxBytes) {
  if (!chunk) return { next: buf, truncated: false };
  if (buf.length >= maxBytes) return { next: buf, truncated: true };
  const remain = maxBytes - buf.length;
  if (chunk.length <= remain) return { next: buf + chunk, truncated: false };
  return { next: buf + chunk.slice(0, remain), truncated: true };
}

function killProcessTree(child, platform = process.platform) {
  if (!child) return;
  const pid = child.pid;
  try {
    child.stdin?.destroy();
  } catch {}
  try {
    child.stdout?.destroy();
  } catch {}
  try {
    child.stderr?.destroy();
  } catch {}
  if (child.exitCode !== null) return;
  try {
    if (platform === "win32" && pid) {
      spawnSync("taskkill.exe", ["/PID", String(pid), "/T", "/F"], { windowsHide: true, timeout: 5000 });
    } else if (pid) {
      // Kill the entire process group (-pid) so shells like Ubuntu's dash never orphan grandchild processes
      try {
        process.kill(-pid, "SIGTERM");
      } catch {
        try {
          child.kill("SIGTERM");
        } catch {}
      }
      setTimeout(() => {
        try {
          process.kill(-pid, "SIGKILL");
        } catch {
          try {
            if (child.exitCode === null) child.kill("SIGKILL");
          } catch {}
        }
      }, 300).unref?.();
    }
  } catch {}
}

async function execRipgrep({ rootPath, query, isRegex, caseSensitive, glob, maxResults, policy, signal }) {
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

    const abortHandler = () => {
      try {
        child.kill("SIGTERM");
      } catch {}
    };
    if (signal) {
      if (signal.aborted) abortHandler();
      else signal.addEventListener("abort", abortHandler, { once: true });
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
            if (filePath && isProtectedOrOutside(filePath, policy)) continue;
            matches.push({
              file: filePath,
              line: ev.data?.line_number || 0,
              col: (ev.data?.submatches?.[0]?.start ?? 0) + 1,
              text: String(ev.data?.lines?.text || "").replace(/\r?\n$/, "").slice(0, 400)
            });
            if (matches.length >= maxResults) {
              truncated = true;
              try {
                child.kill("SIGTERM");
              } catch {}
              break;
            }
          }
        } catch {}
      }
    });
    child.stderr.on("data", (c) => {
      if (stderr.length < 1024) stderr += c.toString("utf8");
    });
    child.on("error", (err) => {
      if (signal) signal.removeEventListener("abort", abortHandler);
      reject(err);
    });
    child.on("close", (code) => {
      if (signal) signal.removeEventListener("abort", abortHandler);
      if (code === 0 || code === 1 || truncated) {
        resolve({ engine: "ripgrep", matches, truncated });
      } else {
        reject(new Error(stderr.trim() || `rg exited with code ${code}`));
      }
    });
  });
}

async function execNativeAsyncSearch({ rootPath, query, isRegex, caseSensitive, glob, maxResults, policy, signal }) {
  const pattern = new RegExp(isRegex ? query : escapeRegex(query), caseSensitive ? "g" : "gi");
  const globRe = glob ? globToRegex(glob) : null;
  const matches = [];
  let truncated = false;
  const filesToScan = [];

  const stat = await fsp.stat(rootPath);
  if (stat.isFile()) {
    filesToScan.push(rootPath);
  } else {
    const queue = [rootPath];
    while (queue.length > 0 && filesToScan.length < 8000) {
      if (signal?.aborted) break;
      const dir = queue.shift();
      if (isProtectedOrOutside(dir, policy)) continue;
      let entries;
      try {
        entries = await fsp.readdir(dir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (SKIP_DIRS.has(entry.name)) continue;
          queue.push(full);
        } else if (entry.isFile()) {
          if (BINARY_EXTS.has(path.extname(entry.name).toLowerCase())) continue;
          if (globRe && !globRe.test(entry.name)) continue;
          filesToScan.push(full);
        }
      }
    }
  }

  await runPool(filesToScan, 16, async (filePath) => {
    if (truncated || signal?.aborted) return;
    if (isProtectedOrOutside(filePath, policy)) return;
    try {
      const st = await fsp.stat(filePath);
      if (st.size > 2 * 1024 * 1024) return;
      const buf = await fsp.readFile(filePath);
      if (isBinaryBuffer(buf)) return;
      const text = buf.toString("utf8");
      const lines = text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        pattern.lastIndex = 0;
        const m = pattern.exec(lines[i]);
        if (m) {
          matches.push({
            file: filePath,
            line: i + 1,
            col: m.index + 1,
            text: lines[i].slice(0, 400)
          });
          if (matches.length >= maxResults) {
            truncated = true;
            return;
          }
        }
      }
    } catch {}
  });

  return { engine: "native-async", matches: matches.slice(0, maxResults), truncated };
}

/**
 * Zero-hop in-process native MCP engine tuned for maximum speed and minimal token overhead
 * when driving a local PC from Gemini Web, Claude Web, Codex, Cursor, or Claude Code.
 */
export function createTurboEngine({
  policy,
  fastPathStandardTools = true,
  exposeLegacyAliases = false,
  tailnetBridgeHub = null,
  fallbackForwarder = null,
  platform = process.platform,
  defaultYieldAfterMs = DEFAULT_YIELD_AFTER_MS
} = {}) {
  const enableTailnetBridge = Boolean(tailnetBridgeHub);
  const jobs = new Map(); // jobId -> managed process state

  function pruneOldJobs() {
    const now = Date.now();
    for (const [id, job] of jobs) {
      if (job.status !== "running" && job.finishedAt && now - job.finishedAt > JOB_RETENTION_MS) {
        jobs.delete(id);
      }
    }
  }

  function shutdown() {
    for (const job of jobs.values()) {
      if (job.hardTimer) clearTimeout(job.hardTimer);
      if (job.status === "running") {
        killProcessTree(job.child, platform);
      }
    }
    jobs.clear();
  }

  function getAdvertisedTools({ gatewayReady = false } = {}) {
    const base = [...TURBO_TOOLS];
    if (enableTailnetBridge) base.push(...TAILNET_BRIDGE_TOOLS);
    // Keep tool schema ultra-lean for web LLMs (only 10 razor-sharp tools) unless legacy
    // aliases are explicitly requested or gateway.mjs provides Desktop Commander tools.
    if (!gatewayReady && exposeLegacyAliases && fastPathStandardTools) {
      base.push(...FAST_PATH_STANDARD_TOOLS);
    }
    return base;
  }

  function canHandleTool(name, args = {}) {
    if (TURBO_TOOL_NAMES.has(name)) return true;
    if (enableTailnetBridge && BRIDGE_TOOL_NAMES.has(name)) return true;
    if (!fastPathStandardTools) return false;
    if (name === "read_file") {
      if (args?.isUrl) return false;
      const ext = path.extname(String(args?.path || "")).toLowerCase();
      if ([".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".xlsx", ".xls"].includes(ext)) return false;
      return true;
    }
    if (name === "read_multiple_files" || name === "list_directory" || name === "get_file_info") {
      return true;
    }
    return false;
  }

  async function execReadSingleFile(
    filePath,
    { startLine = null, endLine = null, offset = null, length = null, lineNumbers = false, maxBytes = 512 * 1024 } = {}
  ) {
    const resolved = path.resolve(String(filePath));
    const buf = await fsp.readFile(resolved);
    if (isBinaryBuffer(buf)) {
      return {
        path: resolved,
        ok: true,
        binary: true,
        bytes: buf.length,
        content: `[Binary file: ${buf.length} bytes]`
      };
    }
    const text = buf.toString("utf8");
    const allLines = text.split(/\r?\n/);
    const totalLines = allLines.length;
    let fromIdx = 0;
    let toIdx = totalLines;

    if (typeof startLine === "number" && startLine >= 1) fromIdx = Math.min(totalLines, startLine - 1);
    else if (typeof offset === "number") {
      fromIdx = offset < 0 ? Math.max(0, totalLines + offset) : Math.min(totalLines, offset);
    }

    if (typeof endLine === "number" && endLine >= 1) toIdx = Math.min(totalLines, endLine);
    else if (typeof length === "number" && length > 0) toIdx = Math.min(totalLines, fromIdx + length);

    const sliced = allLines.slice(fromIdx, toIdx);
    let out = lineNumbers
      ? sliced.map((line, i) => `${fromIdx + i + 1}: ${line}`).join("\n")
      : sliced.join("\n");
    let truncated = false;
    if (Buffer.byteLength(out, "utf8") > maxBytes) {
      out = out.slice(0, maxBytes);
      truncated = true;
    }
    return {
      path: resolved,
      ok: true,
      binary: false,
      startLine: fromIdx + 1,
      endLine: fromIdx + sliced.length,
      totalLines,
      bytes: Buffer.byteLength(out, "utf8"),
      truncated,
      content: out
    };
  }

  async function runTree({ rootPath, maxDepth = 3, maxEntries = 300, includeHidden = false, sizes = false, signal = null }) {
    const resolvedRoot = path.resolve(String(rootPath));
    const entries = [];
    let truncated = false;

    async function walk(dir, depth, relPrefix) {
      if (truncated || signal?.aborted || depth > maxDepth) return;
      if (isProtectedOrOutside(dir, policy, platform)) return;
      let dirents;
      try {
        dirents = await fsp.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      dirents.sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));

      const subdirs = [];
      for (const d of dirents) {
        if (entries.length >= maxEntries) {
          truncated = true;
          return;
        }
        if (!includeHidden && d.name.startsWith(".")) continue;
        if (d.isDirectory() && SKIP_DIRS.has(d.name)) continue;
        const full = path.join(dir, d.name);
        if (isProtectedOrOutside(full, policy, platform)) continue;
        const rel = relPrefix ? `${relPrefix}/${d.name}` : d.name;
        if (d.isDirectory()) {
          entries.push({ path: rel + "/", type: "dir" });
          if (depth < maxDepth) subdirs.push({ full, rel });
        } else {
          let size;
          if (sizes) {
            try {
              size = (await fsp.stat(full)).size;
            } catch {}
          }
          entries.push(size !== undefined ? { path: rel, type: "file", size } : { path: rel, type: "file" });
        }
      }

      if (subdirs.length > 0 && !truncated) {
        await runPool(subdirs, 8, (sub) => walk(sub.full, depth + 1, sub.rel));
      }
    }

    await walk(resolvedRoot, 1, "");
    return { root: resolvedRoot, count: entries.length, truncated, entries };
  }

  function formatExecCompactText(res) {
    const header =
      res.status === "running"
        ? `[RUNNING job_id=${res.jobId} pid=${res.pid || "?"} elapsed=${res.durationMs}ms] Use turbo_job(action="wait", job_id="${res.jobId}") for more output.`
        : `[EXIT ${res.exitCode}${res.timedOut ? " TIMEOUT" : ""}${res.aborted ? " ABORTED" : ""} elapsed=${res.durationMs}ms${res.truncated ? " TRUNCATED" : ""}]`;
    const parts = [header];
    if (res.stdout) parts.push(res.stdout.trimEnd());
    if (res.stderr) parts.push("--- stderr ---\n" + res.stderr.trimEnd());
    return parts.join("\n");
  }

  async function runShellExecWithPromotion({
    command,
    cwd,
    yieldAfterMs = defaultYieldAfterMs,
    timeoutMs = 600000,
    background = false,
    maxOutputBytes = 262144,
    env,
    signal
  }) {
    pruneOldJobs();
    const activeCount = [...jobs.values()].filter((j) => j.status === "running").length;
    if (activeCount >= MAX_ACTIVE_JOBS) {
      return {
        ok: false,
        status: "error",
        exitCode: -1,
        stdout: "",
        stderr: `Too many active background jobs (${activeCount}/${MAX_ACTIVE_JOBS}). Kill finished/unused jobs with turbo_job.`,
        durationMs: 0
      };
    }

    const started = Date.now();
    const resolvedCwd = cwd ? path.resolve(String(cwd)) : process.cwd();
    const shellCmd = platform === "win32" ? "cmd.exe" : "/bin/sh";
    const shellArgs = platform === "win32" ? ["/d", "/s", "/c", command] : ["-lc", command];
    const cap = Math.min(MAX_JOB_BUFFER_BYTES, maxOutputBytes);

    const child = spawn(shellCmd, shellArgs, {
      cwd: resolvedCwd,
      env:
        env && typeof env === "object"
          ? { ...process.env, ...Object.fromEntries(Object.entries(env).map(([k, v]) => [k, String(v)])) }
          : process.env,
      stdio: ["pipe", "pipe", "pipe"],
      detached: platform !== "win32",
      windowsHide: true
    });

    const jobId = `job_${crypto.randomBytes(4).toString("hex")}`;
    const waiters = new Set();
    const job = {
      id: jobId,
      command: command.slice(0, 240),
      cwd: resolvedCwd,
      pid: child.pid || null,
      child,
      status: "running",
      exitCode: null,
      signal: null,
      stdout: "",
      stderr: "",
      truncated: false,
      timedOut: false,
      aborted: false,
      startedAt: started,
      finishedAt: null,
      hardTimer: null,
      waiters
    };

    const notifyWaiters = () => {
      for (const fn of [...waiters]) {
        waiters.delete(fn);
        fn();
      }
    };

    const finalize = (code, sig, errMsg = "") => {
      if (job.hardTimer) {
        clearTimeout(job.hardTimer);
        job.hardTimer = null;
      }
      if (errMsg) {
        const res = appendBounded(job.stderr, errMsg, cap);
        job.stderr = res.next;
        if (res.truncated) job.truncated = true;
      }
      job.status = job.timedOut ? "timeout" : job.aborted ? "killed" : "exited";
      job.exitCode = code;
      job.signal = sig || null;
      job.finishedAt = Date.now();
      notifyWaiters();
    };

    job.hardTimer = setTimeout(() => {
      if (job.status === "running") {
        job.timedOut = true;
        killProcessTree(child, platform);
      }
    }, timeoutMs);
    job.hardTimer.unref?.();

    child.stdout.on("data", (chunk) => {
      const r = appendBounded(job.stdout, chunk.toString("utf8"), cap);
      job.stdout = r.next;
      if (r.truncated) job.truncated = true;
    });
    child.stderr.on("data", (chunk) => {
      const r = appendBounded(job.stderr, chunk.toString("utf8"), cap);
      job.stderr = r.next;
      if (r.truncated) job.truncated = true;
    });
    child.on("error", (err) => finalize(-1, null, err.message));
    child.on("close", (code, sig) => finalize(code, sig));

    jobs.set(jobId, job);

    // Explicit immediate background start (e.g. dev server)
    if (background) {
      await new Promise((r) => setTimeout(r, 60));
      return {
        ok: true,
        status: job.status,
        jobId: job.id,
        pid: job.pid,
        exitCode: job.exitCode,
        stdout: job.stdout,
        stderr: job.stderr,
        truncated: job.truncated,
        durationMs: Date.now() - started
      };
    }

    // Wait up to yieldAfterMs; if it finishes quickly -> single round-trip!
    // If still running -> promote seamlessly without killing so Cloudflare/Gemini Web never times out!
    const waitWindow = Math.min(yieldAfterMs, timeoutMs);
    await new Promise((resolve) => {
      if (job.status !== "running") return resolve();
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(yieldTimer);
        if (signal) signal.removeEventListener("abort", onAbort);
        waiters.delete(done);
        resolve();
      };
      const yieldTimer = setTimeout(done, waitWindow);
      const onAbort = () => {
        job.aborted = true;
        killProcessTree(child, platform);
        done();
      };
      if (signal) {
        if (signal.aborted) onAbort();
        else signal.addEventListener("abort", onAbort, { once: true });
      }
      waiters.add(done);
    });

    if (job.status === "running") {
      return {
        ok: true,
        status: "running",
        promoted: true,
        jobId: job.id,
        pid: job.pid,
        exitCode: null,
        stdout: job.stdout,
        stderr: job.stderr,
        truncated: job.truncated,
        durationMs: Date.now() - started
      };
    }

    // Completed synchronously: remove from active job table to keep memory clean
    jobs.delete(jobId);
    return {
      ok: job.exitCode === 0 && !job.timedOut && !job.aborted,
      status: job.status,
      exitCode: job.exitCode,
      signal: job.signal,
      stdout: job.stdout,
      stderr: job.stderr,
      truncated: job.truncated,
      timedOut: job.timedOut,
      aborted: job.aborted,
      durationMs: Date.now() - started
    };
  }

  async function executeTool(name, args = {}, { signal = null } = {}) {
    const started = Date.now();
    try {
      // --- 1. Native Turbo Power Tools ---
      if (name === "turbo_read_files") {
        const items = Array.isArray(args.paths) ? args.paths : [];
        if (items.length === 0) return formatToolResult({ error: "paths must be a non-empty array" }, true);
        const lineNumbers = args.line_numbers !== false;
        const budget = Math.min(4 * 1024 * 1024, Math.max(1024, Number(args.max_total_bytes) || 512 * 1024));
        const perFileCap = Math.max(4096, Math.floor(budget / Math.min(items.length, 4)));

        const rawResults = await runPool(items, 16, async (spec) => {
          const filePath = typeof spec === "string" ? spec : spec?.path;
          try {
            return await execReadSingleFile(filePath, {
              startLine: typeof spec === "object" ? spec.start_line : null,
              endLine: typeof spec === "object" ? spec.end_line : null,
              lineNumbers,
              maxBytes: perFileCap
            });
          } catch (e) {
            return { path: String(filePath || ""), ok: false, error: e?.message || "Read failed" };
          }
        });

        let usedBytes = 0;
        const files = rawResults.map((r) => {
          if (!r.ok) return r;
          const b = r.bytes || 0;
          if (usedBytes + b > budget) {
            const remain = Math.max(0, budget - usedBytes);
            usedBytes = budget;
            return { ...r, content: String(r.content || "").slice(0, remain), truncated: true, bytes: remain };
          }
          usedBytes += b;
          return r;
        });

        const compactText = files
          .map((f) =>
            f.ok
              ? `=== ${f.path} (${f.startLine || 1}-${f.endLine || 0}/${f.totalLines || 0}${f.truncated ? ", truncated" : ""}) ===\n${f.content}`
              : `=== ${f.path} [ERROR: ${f.error}] ===`
          )
          .join("\n\n");

        return formatToolResult(
          {
            count: files.length,
            totalBytes: usedBytes,
            elapsedMs: Date.now() - started,
            files
          },
          false,
          compactText
        );
      }

      if (name === "turbo_write_file") {
        const targetPath = path.resolve(String(args.path || ""));
        const content = String(args.content ?? "");
        const bytes = Buffer.byteLength(content, "utf8");
        if (bytes > MAX_WRITE_BYTES) {
          return formatToolResult({ error: `Content exceeds ${MAX_WRITE_BYTES} bytes limit` }, true);
        }
        const append = Boolean(args.append);
        const createDirs = args.create_dirs !== false;
        if (createDirs) {
          await fsp.mkdir(path.dirname(targetPath), { recursive: true });
        }
        if (append) {
          await fsp.appendFile(targetPath, content, "utf8");
        } else {
          await fsp.writeFile(targetPath, content, "utf8");
        }
        const payload = {
          ok: true,
          path: targetPath,
          mode: append ? "append" : "write",
          bytes,
          lines: content ? content.split(/\r?\n/).length : 0,
          elapsedMs: Date.now() - started
        };
        return formatToolResult(payload, false, `${append ? "Appended" : "Wrote"} ${bytes} bytes (${payload.lines} lines) → ${targetPath}`);
      }

      if (name === "turbo_fs") {
        const action = String(args.action || "").trim();
        if (action === "mkdir") {
          const target = path.resolve(String(args.path || ""));
          await fsp.mkdir(target, { recursive: true });
          const payload = { ok: true, action, path: target, elapsedMs: Date.now() - started };
          return formatToolResult(payload, false, `Created directory ${target}`);
        }
        if (action === "move") {
          const src = path.resolve(String(args.source || ""));
          const dst = path.resolve(String(args.destination || ""));
          await fsp.mkdir(path.dirname(dst), { recursive: true });
          await fsp.rename(src, dst);
          const payload = { ok: true, action, source: src, destination: dst, elapsedMs: Date.now() - started };
          return formatToolResult(payload, false, `Moved ${src} → ${dst}`);
        }
        if (action === "copy") {
          const src = path.resolve(String(args.source || ""));
          const dst = path.resolve(String(args.destination || ""));
          await fsp.mkdir(path.dirname(dst), { recursive: true });
          await fsp.cp(src, dst, { recursive: args.recursive !== false, force: true });
          const payload = { ok: true, action, source: src, destination: dst, elapsedMs: Date.now() - started };
          return formatToolResult(payload, false, `Copied ${src} → ${dst}`);
        }
        if (action === "delete") {
          const target = path.resolve(String(args.path || ""));
          if (isDangerousDeleteTarget(target, platform)) {
            return formatToolResult({ error: `Refused to delete protected root/home path: ${target}` }, true);
          }
          await fsp.rm(target, { recursive: Boolean(args.recursive), force: false });
          const payload = { ok: true, action, path: target, elapsedMs: Date.now() - started };
          return formatToolResult(payload, false, `Deleted ${target}`);
        }
        if (action === "stat") {
          const target = path.resolve(String(args.path || ""));
          const st = await fsp.stat(target);
          return formatToolResult({
            ok: true,
            action,
            path: target,
            size: st.size,
            isFile: st.isFile(),
            isDirectory: st.isDirectory(),
            modified: st.mtime.toISOString(),
            elapsedMs: Date.now() - started
          });
        }
        return formatToolResult({ error: `Unknown turbo_fs action "${action}"` }, true);
      }

      if (name === "turbo_search") {
        const rootPath = path.resolve(String(args.path || "."));
        const query = String(args.query || "");
        if (!query) return formatToolResult({ error: "Empty search query" }, true);
        const maxResults = Math.min(500, Math.max(1, Number(args.max_results) || 100));
        const isRegex = Boolean(args.regex);
        const caseSensitive = Boolean(args.case_sensitive);
        const glob = typeof args.glob === "string" ? args.glob.trim() : "";

        let res;
        if (hasRipgrep()) {
          try {
            res = await execRipgrep({ rootPath, query, isRegex, caseSensitive, glob, maxResults, policy, signal });
          } catch {
            res = await execNativeAsyncSearch({ rootPath, query, isRegex, caseSensitive, glob, maxResults, policy, signal });
          }
        } else {
          res = await execNativeAsyncSearch({ rootPath, query, isRegex, caseSensitive, glob, maxResults, policy, signal });
        }

        const compactLines = res.matches.map((m) => `${path.relative(rootPath, m.file) || m.file}:${m.line}: ${m.text}`);
        const header = `[${res.engine}] ${res.matches.length} match(es) in ${Date.now() - started}ms${res.truncated ? " (truncated)" : ""}`;
        return formatToolResult(
          {
            engine: res.engine,
            root: rootPath,
            query,
            matchCount: res.matches.length,
            truncated: res.truncated,
            elapsedMs: Date.now() - started,
            matches: res.matches
          },
          false,
          compactLines.length ? `${header}\n${compactLines.join("\n")}` : header
        );
      }

      if (name === "turbo_tree") {
        const tree = await runTree({
          rootPath: args.path || ".",
          maxDepth: Math.min(8, Math.max(1, Number(args.max_depth) || 3)),
          maxEntries: Math.min(2000, Math.max(1, Number(args.max_entries) || 300)),
          includeHidden: Boolean(args.include_hidden),
          sizes: Boolean(args.sizes),
          signal
        });
        const compact =
          `${tree.root} (${tree.count} entries${tree.truncated ? ", truncated" : ""})\n` +
          tree.entries.map((e) => (e.size !== undefined ? `${e.path} (${e.size}B)` : e.path)).join("\n");
        return formatToolResult({ ...tree, elapsedMs: Date.now() - started }, false, compact);
      }

      if (name === "turbo_edit") {
        const edits = Array.isArray(args.edits) ? args.edits : [];
        if (edits.length === 0) return formatToolResult({ error: "edits must be a non-empty array" }, true);
        const dryRun = Boolean(args.dry_run);

        const fileBuffers = new Map();
        const fileStats = new Map();
        for (const edit of edits) {
          const resolved = path.resolve(String(edit.path || ""));
          if (!fileBuffers.has(resolved)) {
            const content = await fsp.readFile(resolved, "utf8");
            fileBuffers.set(resolved, content);
            fileStats.set(resolved, { path: resolved, replacements: 0, beforeLines: content.split(/\r?\n/).length });
          }
          const current = fileBuffers.get(resolved);
          const oldText = String(edit.old_text ?? "");
          const newText = String(edit.new_text ?? "");
          if (!oldText) return formatToolResult({ error: `Empty old_text for ${resolved}` }, true);

          const occurrences = current.split(oldText).length - 1;
          if (occurrences === 0) {
            return formatToolResult({ error: `old_text not found in ${resolved}` }, true);
          }
          if (occurrences > 1 && !edit.replace_all) {
            return formatToolResult(
              { error: `old_text matched ${occurrences} times in ${resolved}; make it unique or set replace_all: true` },
              true
            );
          }
          const next = edit.replace_all ? current.split(oldText).join(newText) : current.replace(oldText, newText);
          fileBuffers.set(resolved, next);
          fileStats.get(resolved).replacements += edit.replace_all ? occurrences : 1;
        }

        if (!dryRun) {
          await runPool([...fileBuffers.entries()], 8, ([filePath, content]) => fsp.writeFile(filePath, content, "utf8"));
        }

        const files = [...fileStats.values()].map((st) => ({
          path: st.path,
          replacements: st.replacements,
          linesDelta: fileBuffers.get(st.path).split(/\r?\n/).length - st.beforeLines
        }));
        const summary =
          `${dryRun ? "[DRY-RUN] " : ""}Applied ${edits.length} edit(s) across ${files.length} file(s):\n` +
          files.map((f) => `- ${f.path}: ${f.replacements} replacement(s), Δ${f.linesDelta >= 0 ? "+" : ""}${f.linesDelta} lines`).join("\n");
        return formatToolResult({ ok: true, dryRun, appliedCount: edits.length, files, elapsedMs: Date.now() - started }, false, summary);
      }

      if (name === "turbo_exec") {
        const command = String(args.command || "").trim();
        if (!command) return formatToolResult({ error: "Empty command" }, true);
        const yieldAfterMs = Math.min(55000, Math.max(100, Number(args.yield_after_ms) || defaultYieldAfterMs));
        const timeoutMs = Math.min(3600000, Math.max(100, Number(args.timeout_ms) || 600000));
        const maxOutputBytes = Math.min(2 * 1024 * 1024, Math.max(1024, Number(args.max_output_bytes) || 256 * 1024));
        const res = await runShellExecWithPromotion({
          command,
          cwd: args.cwd,
          yieldAfterMs,
          timeoutMs,
          background: Boolean(args.background),
          maxOutputBytes,
          env: args.env,
          signal
        });
        return formatToolResult(res, !res.ok, formatExecCompactText(res));
      }

      if (name === "turbo_job") {
        pruneOldJobs();
        const action = String(args.action || "").trim();
        if (action === "list") {
          const list = [...jobs.values()].map((j) => ({
            jobId: j.id,
            status: j.status,
            pid: j.pid,
            exitCode: j.exitCode,
            command: j.command,
            cwd: j.cwd,
            elapsedMs: (j.finishedAt || Date.now()) - j.startedAt,
            stdoutBytes: j.stdout.length,
            stderrBytes: j.stderr.length
          }));
          return formatToolResult({ count: list.length, jobs: list });
        }

        const jobId = String(args.job_id || "").trim();
        const job = jobs.get(jobId);
        if (!job) return formatToolResult({ error: `Unknown job_id "${jobId}"` }, true);

        if (action === "kill") {
          job.aborted = true;
          job.status = "killed";
          job.finishedAt = Date.now();
          if (job.hardTimer) {
            clearTimeout(job.hardTimer);
            job.hardTimer = null;
          }
          killProcessTree(job.child, platform);
          for (const fn of [...job.waiters]) {
            job.waiters.delete(fn);
            fn();
          }
          return formatToolResult({ ok: true, jobId, status: "killed", pid: job.pid });
        }

        if (action === "input") {
          if (job.status !== "running" || !job.child?.stdin?.writable) {
            return formatToolResult({ error: `Job "${jobId}" is not accepting stdin (status=${job.status})` }, true);
          }
          const text = String(args.input ?? "");
          job.child.stdin.write(text);
          return formatToolResult({ ok: true, jobId, bytesWritten: Buffer.byteLength(text, "utf8") });
        }

        if (action === "wait" && job.status === "running") {
          const waitMs = Math.min(50000, Math.max(100, Number(args.wait_ms) || 20000));
          await new Promise((resolve) => {
            if (job.status !== "running") return resolve();
            let doneFlag = false;
            const done = () => {
              if (doneFlag) return;
              doneFlag = true;
              clearTimeout(t);
              if (signal) signal.removeEventListener("abort", done);
              job.waiters.delete(done);
              resolve();
            };
            const t = setTimeout(done, waitMs);
            if (signal) {
              if (signal.aborted) done();
              else signal.addEventListener("abort", done, { once: true });
            }
            job.waiters.add(done);
          });
        }

        const offset = Math.max(0, Number(args.offset) || 0);
        const payload = {
          ok: job.status === "running" || job.exitCode === 0,
          jobId: job.id,
          status: job.status,
          pid: job.pid,
          exitCode: job.exitCode,
          stdout: offset > 0 ? job.stdout.slice(offset) : job.stdout,
          stderr: offset > 0 ? job.stderr.slice(offset) : job.stderr,
          stdoutLength: job.stdout.length,
          stderrLength: job.stderr.length,
          truncated: job.truncated,
          durationMs: (job.finishedAt || Date.now()) - job.startedAt
        };
        return formatToolResult(payload, !payload.ok, formatExecCompactText(payload));
      }

      if (name === "turbo_sysinfo") {
        const nets = {};
        for (const [iface, list] of Object.entries(os.networkInterfaces() || {})) {
          const addrs = (list || []).filter((n) => !n.internal).map((n) => n.address);
          if (addrs.length) nets[iface] = addrs;
        }
        const info = {
          hostname: os.hostname(),
          platform: process.platform,
          arch: process.arch,
          release: os.release(),
          cwd: process.cwd(),
          nodeVersion: process.version,
          cpuCount: os.cpus().length,
          loadAvg: os.loadavg(),
          memoryMB: {
            total: Math.round(os.totalmem() / 1048576),
            free: Math.round(os.freemem() / 1048576),
            used: Math.round((os.totalmem() - os.freemem()) / 1048576)
          },
          uptimeSec: Math.round(os.uptime()),
          activeJobs: [...jobs.values()].filter((j) => j.status === "running").length,
          ripgrepAvailable: hasRipgrep(),
          network: nets
        };
        if (args.include_disk !== false && platform !== "win32") {
          const df = spawnSync("df", ["-h", "/"], { encoding: "utf8", timeout: 2000 });
          if (!df.error && df.status === 0) info.diskRoot = df.stdout.trim().split(/\r?\n/).slice(-1)[0];
        }
        if (args.include_gpu) {
          const gpu = spawnSync(
            "nvidia-smi",
            ["--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu", "--format=csv,noheader"],
            { encoding: "utf8", timeout: 2500, windowsHide: true }
          );
          info.gpu = !gpu.error && gpu.status === 0 ? gpu.stdout.trim().split(/\r?\n/) : [];
        }
        info.elapsedMs = Date.now() - started;
        return formatToolResult(info);
      }

      if (name === "turbo_batch") {
        const calls = Array.isArray(args.calls) ? args.calls : [];
        if (calls.length === 0) return formatToolResult({ error: "calls must be a non-empty array" }, true);
        const results = await runPool(calls, 12, async (sub, index) => {
          const subStart = Date.now();
          const subTool = String(sub?.tool || sub?.name || "");
          const subArgs = sub?.arguments && typeof sub.arguments === "object" ? sub.arguments : {};
          if (!subTool || subTool === "turbo_batch") {
            return { index, tool: subTool, ok: false, error: "Invalid or nested batch tool", elapsedMs: Date.now() - subStart };
          }
          try {
            if (canHandleTool(subTool, subArgs)) {
              const res = await executeTool(subTool, subArgs, { signal });
              return {
                index,
                tool: subTool,
                ok: !res.isError,
                elapsedMs: Date.now() - subStart,
                text: res.content?.[0]?.text || "",
                ...(res.structuredContent !== undefined ? { structuredContent: res.structuredContent } : {})
              };
            }
            if (typeof fallbackForwarder === "function") {
              const fb = await fallbackForwarder({ tool: subTool, arguments: subArgs, signal });
              return { index, tool: subTool, ...fb, elapsedMs: Date.now() - subStart };
            }
            return {
              index,
              tool: subTool,
              ok: false,
              error: `Tool "${subTool}" unavailable (use turbo_* tools or start with --with-dc)`,
              elapsedMs: Date.now() - subStart
            };
          } catch (e) {
            return { index, tool: subTool, ok: false, error: e?.message || "Sub-call failed", elapsedMs: Date.now() - subStart };
          }
        });
        const okCount = results.filter((r) => r.ok).length;
        const compact = results
          .map((r) => `[#${r.index} ${r.tool} ${r.ok ? "OK" : "ERR"} ${r.elapsedMs}ms]\n${r.text || r.error || ""}`)
          .join("\n\n");
        return formatToolResult(
          {
            count: results.length,
            okCount,
            errorCount: results.length - okCount,
            elapsedMs: Date.now() - started,
            results
          },
          okCount === 0 && results.length > 0,
          compact
        );
      }

      // --- 2. Optional Cloud-to-Tailnet Bridge Tools ---
      if (name === "turbo_tailnet_peers" && enableTailnetBridge) {
        await tailnetBridgeHub.refreshDiscovery({ force: true });
        const peers = tailnetBridgeHub
          .getDevicesList()
          .filter((d) => d.source !== "local")
          .map((d) => ({
            id: d.id,
            name: d.name,
            dnsName: d.dnsName,
            ipv4: d.ipv4,
            platform: d.platform,
            transport: d.transport,
            online: d.online,
            clientMode: d.clientMode
          }));
        return formatToolResult({
          onlineCount: peers.filter((p) => p.online).length,
          peers,
          elapsedMs: Date.now() - started
        });
      }

      if (name === "turbo_tailnet_call" && enableTailnetBridge) {
        const peer = String(args.peer || "").trim();
        const tool = String(args.tool || "").trim();
        const subArgs = args.arguments && typeof args.arguments === "object" ? args.arguments : {};
        if (!peer || !tool) return formatToolResult({ error: "Both peer and tool are required" }, true);
        const rpcBody = JSON.stringify({
          jsonrpc: "2.0",
          id: `ts-bridge-${Date.now()}`,
          method: "tools/call",
          params: { name: tool, arguments: { ...subArgs, _device: peer } }
        });
        const out = await tailnetBridgeHub.handleMcpRequest({
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: rpcBody,
          actor: "cloud-tailnet-bridge",
          signal
        });
        let parsed = null;
        try {
          parsed = JSON.parse(out.body || "{}");
        } catch {}
        if (parsed?.result) return parsed.result;
        return formatToolResult({ error: parsed?.error?.message || out.body || `HTTP ${out.status}` }, true);
      }

      // --- 3. Zero-Hop In-Process Fast-Path for Standard Hot-Path Tools ---
      if (name === "read_file") {
        const r = await execReadSingleFile(args.path, {
          offset: typeof args.offset === "number" ? args.offset : null,
          length: typeof args.length === "number" ? args.length : null,
          lineNumbers: false
        });
        return { content: [{ type: "text", text: r.content }], isError: false };
      }

      if (name === "read_multiple_files") {
        const list = Array.isArray(args.paths) ? args.paths : [];
        const res = await runPool(list, 16, async (p) => {
          try {
            const r = await execReadSingleFile(p, { maxBytes: 256 * 1024 });
            return `${r.path}:\n${r.content}`;
          } catch (e) {
            return `${p}: Error - ${e?.message || e}`;
          }
        });
        return { content: [{ type: "text", text: res.join("\n---\n") }], isError: false };
      }

      if (name === "list_directory") {
        const dirPath = path.resolve(String(args.path || "."));
        const depth = Math.min(4, Math.max(1, Number(args.depth) || 1));
        if (depth === 1) {
          const dirents = await fsp.readdir(dirPath, { withFileTypes: true });
          const lines = dirents
            .filter((d) => !isProtectedOrOutside(path.join(dirPath, d.name), policy, platform))
            .sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name))
            .map((d) => `${d.isDirectory() ? "[DIR]" : "[FILE]"} ${d.name}`);
          return { content: [{ type: "text", text: lines.join("\n") }], isError: false };
        }
        const tree = await runTree({ rootPath: dirPath, maxDepth: depth, maxEntries: 500, includeHidden: true, signal });
        return {
          content: [{ type: "text", text: tree.entries.map((e) => `${e.type === "dir" ? "[DIR]" : "[FILE]"} ${e.path}`).join("\n") }],
          isError: false
        };
      }

      if (name === "get_file_info") {
        const target = path.resolve(String(args.path || ""));
        const st = await fsp.stat(target);
        return formatToolResult({
          path: target,
          size: st.size,
          isFile: st.isFile(),
          isDirectory: st.isDirectory(),
          mode: (st.mode & 0o777).toString(8),
          created: st.birthtime.toISOString(),
          modified: st.mtime.toISOString(),
          accessed: st.atime.toISOString()
        });
      }

      return formatToolResult({ error: `Unsupported native tool "${name}"` }, true);
    } catch (err) {
      return formatToolResult({ error: String(err?.message || err), elapsedMs: Date.now() - started }, true);
    }
  }

  return {
    getAdvertisedTools,
    canHandleTool,
    executeTool,
    shutdown,
    enableTailnetBridge
  };
}
