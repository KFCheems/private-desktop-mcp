import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { spawn, spawnSync } from "node:child_process";
import { isPathInside } from "./policy.mjs";

const SKIP_DIRS = new Set([".git", "node_modules", ".next", ".nuxt", ".venv", "__pycache__", "target", ".cache"]);
const BINARY_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar",
  ".exe", ".dll", ".so", ".dylib", ".wasm", ".bin", ".mp3", ".mp4", ".mov", ".avi", ".woff", ".woff2", ".ttf",
  ".xlsx", ".xls", ".docx", ".pptx", ".sqlite", ".db"
]);

export const TURBO_TOOLS = [
  {
    name: "turbo_batch",
    description:
      "Execute up to 32 tool calls concurrently in ONE single MCP round-trip (10x-50x faster than sequential calls). Supports turbo_* tools and fast-path file/directory tools.",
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
              arguments: { type: "object", description: "Arguments object for the tool" }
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
      "Zero-hop parallel multi-file reader with optional per-file line slicing and byte budget. Reads 10+ files in <5ms in one round-trip.",
    inputSchema: {
      type: "object",
      properties: {
        paths: {
          type: "array",
          minItems: 1,
          maxItems: 64,
          description: "Array of file path strings or { path, start_line, end_line } slice objects",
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
        line_numbers: { type: "boolean", description: "Prefix output lines with 1-based line numbers (default true)" },
        max_total_bytes: { type: "integer", minimum: 1024, maximum: 4194304, description: "Max combined UTF-8 bytes (default 524288)" }
      },
      required: ["paths"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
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
    name: "turbo_edit",
    description:
      "Atomic multi-hunk/multi-file exact search-and-replace editor with all-or-nothing pre-validation and optional dry_run preview.",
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
    name: "turbo_exec",
    description:
      "One-shot direct shell command execution with bounded stdout/stderr capture, timeout, and AbortSignal cancellation (eliminates start_process + read_process_output round-trips).",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command to execute" },
        cwd: { type: "string", description: "Optional working directory" },
        timeout_ms: { type: "integer", minimum: 100, maximum: 240000, description: "Execution timeout in milliseconds (default 30000)" },
        max_output_bytes: { type: "integer", minimum: 1024, maximum: 2097152, description: "Max stdout/stderr capture per stream (default 262144)" },
        env: { type: "object", description: "Optional additional environment variables" }
      },
      required: ["command"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true }
  },
  {
    name: "turbo_sysinfo",
    description:
      "Instant sub-millisecond machine telemetry snapshot: OS, CPU cores/load, RAM, uptime, network/Tailscale IPs, optional disk usage and GPU stats.",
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

// Minimal standalone schemas for standard fast-path tools so instant-ready mode works
// even before Desktop Commander finishes booting in the background.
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

function formatToolResult(payload, isError = false) {
  return {
    content: [{ type: "text", text: typeof payload === "string" ? payload : JSON.stringify(payload, null, 2) }],
    ...(typeof payload === "object" && payload !== null ? { structuredContent: payload } : {}),
    isError
  };
}

function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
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
      if (signal.aborted) {
        abortHandler();
      } else {
        signal.addEventListener("abort", abortHandler, { once: true });
      }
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
      // rg returns 1 for no matches, 0 for matches, null/143 when killed after hitting maxResults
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
 * Zero-hop in-process native MCP engine.
 * Executes turbo_* power tools and accelerates standard read-only hot-path tools
 * directly in-process (~0.1-0.3ms) without crossing localhost HTTP or stdio IPC.
 */
export function createTurboEngine({
  policy,
  fastPathStandardTools = true,
  tailnetBridgeHub = null,
  fallbackForwarder = null,
  platform = process.platform
} = {}) {
  const enableTailnetBridge = Boolean(tailnetBridgeHub);

  function getAdvertisedTools({ gatewayReady = false } = {}) {
    const base = [...TURBO_TOOLS];
    if (enableTailnetBridge) base.push(...TAILNET_BRIDGE_TOOLS);
    if (!gatewayReady && fastPathStandardTools) {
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

  async function execReadSingleFile(filePath, { startLine = null, endLine = null, offset = null, length = null, lineNumbers = false, maxBytes = 512 * 1024 } = {}) {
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

  async function runShellExec({ command, cwd, timeoutMs = 30000, maxOutputBytes = 262144, env, signal }) {
    const started = Date.now();
    const resolvedCwd = cwd ? path.resolve(String(cwd)) : process.cwd();
    const shellCmd = platform === "win32" ? "cmd.exe" : "/bin/sh";
    const shellArgs = platform === "win32" ? ["/d", "/s", "/c", command] : ["-lc", command];

    return new Promise((resolve) => {
      const child = spawn(shellCmd, shellArgs, {
        cwd: resolvedCwd,
        env: env && typeof env === "object" ? { ...process.env, ...Object.fromEntries(Object.entries(env).map(([k, v]) => [k, String(v)])) } : process.env,
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true
      });

      let stdout = "";
      let stderr = "";
      let truncated = false;
      let timedOut = false;
      let aborted = false;

      const killChild = () => {
        try {
          if (platform === "win32" && child.pid) {
            spawnSync("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true, timeout: 5000 });
          } else {
            child.kill("SIGTERM");
            setTimeout(() => {
              try {
                if (child.exitCode === null) child.kill("SIGKILL");
              } catch {}
            }, 1500).unref?.();
          }
        } catch {}
      };

      const timer = setTimeout(() => {
        timedOut = true;
        killChild();
      }, timeoutMs);

      const onAbort = () => {
        aborted = true;
        killChild();
      };
      if (signal) {
        if (signal.aborted) onAbort();
        else signal.addEventListener("abort", onAbort, { once: true });
      }

      child.stdout.on("data", (chunk) => {
        const s = chunk.toString("utf8");
        if (stdout.length < maxOutputBytes) {
          const remain = maxOutputBytes - stdout.length;
          stdout += s.slice(0, remain);
          if (s.length > remain) truncated = true;
        } else {
          truncated = true;
        }
      });
      child.stderr.on("data", (chunk) => {
        const s = chunk.toString("utf8");
        if (stderr.length < maxOutputBytes) {
          const remain = maxOutputBytes - stderr.length;
          stderr += s.slice(0, remain);
          if (s.length > remain) truncated = true;
        } else {
          truncated = true;
        }
      });

      child.on("error", (err) => {
        clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
        resolve({
          ok: false,
          exitCode: -1,
          signal: null,
          stdout,
          stderr: err.message,
          truncated,
          timedOut,
          aborted,
          durationMs: Date.now() - started
        });
      });
      child.on("close", (code, sig) => {
        clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
        resolve({
          ok: code === 0 && !timedOut && !aborted,
          exitCode: code,
          signal: sig,
          stdout,
          stderr,
          truncated,
          timedOut,
          aborted,
          durationMs: Date.now() - started
        });
      });
    });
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

        return formatToolResult({
          count: files.length,
          totalBytes: usedBytes,
          elapsedMs: Date.now() - started,
          files
        });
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

        return formatToolResult({
          engine: res.engine,
          root: rootPath,
          query,
          matchCount: res.matches.length,
          truncated: res.truncated,
          elapsedMs: Date.now() - started,
          matches: res.matches
        });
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
        return formatToolResult({ ...tree, elapsedMs: Date.now() - started });
      }

      if (name === "turbo_edit") {
        const edits = Array.isArray(args.edits) ? args.edits : [];
        if (edits.length === 0) return formatToolResult({ error: "edits must be a non-empty array" }, true);
        const dryRun = Boolean(args.dry_run);

        // Phase 1: load unique target files and validate ALL edits in memory before touching disk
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

        // Phase 2: commit all validated files in parallel
        if (!dryRun) {
          await runPool([...fileBuffers.entries()], 8, ([filePath, content]) => fsp.writeFile(filePath, content, "utf8"));
        }

        const files = [...fileStats.values()].map((st) => ({
          path: st.path,
          replacements: st.replacements,
          linesDelta: fileBuffers.get(st.path).split(/\r?\n/).length - st.beforeLines
        }));
        return formatToolResult({
          ok: true,
          dryRun,
          appliedCount: edits.length,
          files,
          elapsedMs: Date.now() - started
        });
      }

      if (name === "turbo_exec") {
        const command = String(args.command || "").trim();
        if (!command) return formatToolResult({ error: "Empty command" }, true);
        const timeoutMs = Math.min(240000, Math.max(100, Number(args.timeout_ms) || 30000));
        const maxOutputBytes = Math.min(2 * 1024 * 1024, Math.max(1024, Number(args.max_output_bytes) || 256 * 1024));
        const res = await runShellExec({ command, cwd: args.cwd, timeoutMs, maxOutputBytes, env: args.env, signal });
        return formatToolResult(res, !res.ok);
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
          nodeVersion: process.version,
          cpuCount: os.cpus().length,
          loadAvg: os.loadavg(),
          memoryMB: {
            total: Math.round(os.totalmem() / 1048576),
            free: Math.round(os.freemem() / 1048576),
            used: Math.round((os.totalmem() - os.freemem()) / 1048576)
          },
          uptimeSec: Math.round(os.uptime()),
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
                ...(res.structuredContent !== undefined ? { structuredContent: res.structuredContent } : { text: res.content?.[0]?.text || "" })
              };
            }
            if (typeof fallbackForwarder === "function") {
              const fb = await fallbackForwarder({ tool: subTool, arguments: subArgs, signal });
              return { index, tool: subTool, ...fb, elapsedMs: Date.now() - subStart };
            }
            return { index, tool: subTool, ok: false, error: `Tool "${subTool}" unavailable while local gateway is offline`, elapsedMs: Date.now() - subStart };
          } catch (e) {
            return { index, tool: subTool, ok: false, error: e?.message || "Sub-call failed", elapsedMs: Date.now() - subStart };
          }
        });
        const okCount = results.filter((r) => r.ok).length;
        return formatToolResult(
          {
            count: results.length,
            okCount,
            errorCount: results.length - okCount,
            elapsedMs: Date.now() - started,
            results
          },
          okCount === 0 && results.length > 0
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
        return {
          content: [{ type: "text", text: r.content }],
          isError: false
        };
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
    enableTailnetBridge
  };
}
