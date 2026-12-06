import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runPool } from "../core/mcp-hub.mjs";
import { isPathInside } from "./policy.mjs";

const REPO_ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const SKIP_DIRS = new Set([".git", "node_modules", ".next", ".nuxt", ".venv", "__pycache__", "target", ".cache", "dist", "build"]);
const CODE_EXTS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs", ".py", ".go", ".java", ".kt", ".c", ".h", ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift", ".sh", ".sql"]);

const SYMBOL_PATTERNS = [
  [/^(?:export\s+default\s+|export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)/, "function"],
  [/^(?:export\s+default\s+|export\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)/, "class"],
  [/^(?:export\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)/, "interface"],
  [/^(?:export\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*[=<]/, "type"],
  [/^(?:export\s+)?(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)/, "fn"],
  [/^(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)/, "struct"],
  [/^(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_][A-Za-z0-9_]*)/, "enum"],
  [/^(?:pub(?:\([^)]*\))?\s+)?trait\s+([A-Za-z_][A-Za-z0-9_]*)/, "trait"],
  [/^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/, "def"],
  [/^func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/, "func"],
  [/^export\s+const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\(|[A-Za-z_$][A-Za-z0-9_$]*\s*=>|function\b)/, "const"]
];

let cachedNativeBin = undefined;
export function findNativeBinary({ env = process.env, platform = process.platform } = {}) {
  if (cachedNativeBin !== undefined) return cachedNativeBin;
  const exe = platform === "win32" ? "pcc-native.exe" : "pcc-native";
  const candidates = [
    String(env.PCC_NATIVE_BIN || "").trim(),
    path.join(REPO_ROOT, "native", "pcc-native", "target", "release", exe),
    path.join(REPO_ROOT, "native", "bin", exe)
  ].filter(Boolean);
  for (const c of candidates) {
    try { if (fs.existsSync(c)) { cachedNativeBin = c; return c; } } catch {}
  }
  cachedNativeBin = null;
  return null;
}

function execNativeJson(bin, args, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    execFile(bin, args, { encoding: "utf8", timeout: timeoutMs, windowsHide: true, maxBuffer: 16 * 1024 * 1024 }, (err, stdout) => {
      if (err) { reject(err); return; }
      try { resolve(JSON.parse(stdout || "{}")); } catch (e) { reject(e); }
    });
  });
}

export async function searchWithNativeRust({ rootPath, query, caseSensitive = false, maxResults = 100 }) {
  const bin = findNativeBinary();
  if (!bin) return null;
  const res = await execNativeJson(bin, ["search", rootPath, query, caseSensitive ? "1" : "0", String(maxResults)]);
  if (!res?.ok || !Array.isArray(res.matches)) return null;
  return { engine: "rust-native", matches: res.matches, truncated: Boolean(res.truncated), elapsedUs: res.elapsedUs || 0 };
}

function extractSymbolsFromText(text, relFile) {
  const out = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trimStart();
    if (!t || t.startsWith("//") || t.startsWith("#") || t.startsWith("*")) continue;
    for (const [re, kind] of SYMBOL_PATTERNS) {
      const m = re.exec(t);
      if (m) { out.push({ name: m[1], lower: m[1].toLowerCase(), kind, file: relFile, line: i + 1 }); break; }
    }
  }
  return out;
}

function isProtectedOrOutside(candidatePath, policy, platform = process.platform) {
  for (const dir of policy?.protectedDirs || []) if (isPathInside(candidatePath, dir, platform)) return true;
  if (policy?.allowDirs?.length > 0 && !policy.allowDirs.some((r) => isPathInside(candidatePath, r, platform))) return true;
  return false;
}

function fuzzyScore(lowerTarget, lowerQuery) {
  if (!lowerQuery) return 1;
  const base = lowerTarget.slice(lowerTarget.lastIndexOf("/") + 1);
  if (base === lowerQuery || lowerTarget === lowerQuery) return 100;
  if (base.startsWith(lowerQuery)) return 85;
  if (lowerTarget.includes(lowerQuery)) return 70;
  let qi = 0;
  for (let i = 0; i < lowerTarget.length && qi < lowerQuery.length; i++) {
    if (lowerTarget[i] === lowerQuery[qi]) qi++;
  }
  return qi === lowerQuery.length ? 40 : 0;
}

/**
 * Live incremental Workspace File & Symbol Indexer.
 * Uses the compiled Rust `pcc-native` binary when present (multi-threaded, ~2ms full scan)
 * and falls back cleanly to parallel async Node scanning, kept fresh via fs.watch + tool hooks.
 */
export function createWorkspaceIndex({
  rootDir = process.cwd(),
  policy = null,
  platform = process.platform,
  watch = true,
  maxFiles = 12000,
  maxSymbols = 20000,
  nativeBin: nativeBinOverride = undefined
} = {}) {
  const root = path.resolve(rootDir);
  let files = [];
  let symbols = [];
  let engine = "uninitialized";
  let lastBuildMs = 0;
  let ready = false;
  let buildPromise = null;
  let watcher = null;
  let debounceTimer = null;
  let closed = false;

  async function rebuild() {
    if (closed) return;
    if (buildPromise) return buildPromise;
    buildPromise = (async () => {
      const t0 = performance.now();
      const nativeBin = nativeBinOverride !== undefined ? nativeBinOverride : findNativeBinary({ platform });
      let rawFiles = null;
      let rawSymbols = null;

      if (nativeBin) {
        try {
          const out = await execNativeJson(nativeBin, ["index", root, String(maxFiles), String(maxSymbols)]);
          if (out?.ok && Array.isArray(out.files) && Array.isArray(out.symbols)) {
            rawFiles = out.files;
            rawSymbols = out.symbols;
            engine = "rust-native";
          }
        } catch {}
      }

      if (!rawFiles) {
        engine = "node-async";
        rawFiles = [];
        const queue = [{ dir: root, rel: "" }];
        while (queue.length > 0 && rawFiles.length < maxFiles) {
          const cur = queue.shift();
          if (isProtectedOrOutside(cur.dir, policy, platform)) continue;
          let dirents;
          try { dirents = await fsp.readdir(cur.dir, { withFileTypes: true }); } catch { continue; }
          for (const d of dirents) {
            if (d.name.startsWith(".")) continue;
            const full = path.join(cur.dir, d.name);
            const rel = cur.rel ? `${cur.rel}/${d.name}` : d.name;
            if (d.isDirectory()) {
              if (!SKIP_DIRS.has(d.name)) queue.push({ dir: full, rel });
            } else if (d.isFile()) {
              let size = 0;
              try { size = (await fsp.stat(full)).size; } catch {}
              rawFiles.push({ path: rel, size });
              if (rawFiles.length >= maxFiles) break;
            }
          }
        }
        rawSymbols = [];
        const codeFiles = rawFiles.filter((f) => f.size <= 512 * 1024 && CODE_EXTS.has(path.extname(f.path).toLowerCase()));
        await runPool(codeFiles, 16, async (f) => {
          if (rawSymbols.length >= maxSymbols) return;
          const full = path.join(root, f.path);
          if (isProtectedOrOutside(full, policy, platform)) return;
          try {
            const text = await fsp.readFile(full, "utf8");
            for (const s of extractSymbolsFromText(text, f.path)) {
              if (rawSymbols.length < maxSymbols) rawSymbols.push(s);
            }
          } catch {}
        });
      }

      // Enforce local policy filter on indexed results
      const nextFiles = [];
      const allowedSet = new Set();
      for (const f of rawFiles) {
        const full = path.join(root, f.path);
        if (isProtectedOrOutside(full, policy, platform)) continue;
        allowedSet.add(f.path);
        nextFiles.push({ path: f.path, lower: f.path.toLowerCase(), size: f.size || 0 });
      }
      const nextSymbols = [];
      for (const s of rawSymbols) {
        if (!allowedSet.has(s.file)) continue;
        nextSymbols.push({ name: s.name, lower: (s.lower || s.name.toLowerCase()), kind: s.kind, file: s.file, line: s.line });
      }
      files = nextFiles;
      symbols = nextSymbols;
      lastBuildMs = Number((performance.now() - t0).toFixed(2));
      ready = true;
    })();
    try { await buildPromise; } finally { buildPromise = null; }
  }

  async function notifyFileChanged(absPath) {
    if (closed) return;
    const rel = path.relative(root, path.resolve(String(absPath || ""))).replace(/\\/g, "/");
    if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) return;
    const full = path.join(root, rel);
    if (isProtectedOrOutside(full, policy, platform)) return;
    try {
      const st = await fsp.stat(full);
      if (!st.isFile()) return;
      const existingIdx = files.findIndex((f) => f.path === rel);
      const entry = { path: rel, lower: rel.toLowerCase(), size: st.size };
      if (existingIdx >= 0) files[existingIdx] = entry;
      else files.push(entry);
      symbols = symbols.filter((s) => s.file !== rel);
      if (st.size <= 512 * 1024 && CODE_EXTS.has(path.extname(rel).toLowerCase())) {
        const text = await fsp.readFile(full, "utf8");
        symbols.push(...extractSymbolsFromText(text, rel));
      }
    } catch {
      files = files.filter((f) => f.path !== rel);
      symbols = symbols.filter((s) => s.file !== rel);
    }
  }

  if (watch) {
    try {
      watcher = fs.watch(root, { recursive: true }, (_ev, filename) => {
        if (closed || !filename) return;
        const firstSeg = String(filename).split(/[\\/]/)[0];
        if (SKIP_DIRS.has(firstSeg) || firstSeg.startsWith(".")) return;
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(() => { rebuild().catch(() => {}); }, 250);
        debounceTimer.unref?.();
      });
      watcher.on("error", () => {});
      watcher.unref?.();
    } catch {}
  }

  async function ensureReady() {
    if (!ready) await rebuild();
    return getStats();
  }

  async function locate(query, { maxResults = 50 } = {}) {
    await ensureReady();
    const t0 = performance.now();
    const q = String(query || "").trim().toLowerCase();
    const scored = [];
    for (const f of files) {
      const score = fuzzyScore(f.lower, q);
      if (score > 0) scored.push({ path: f.path, size: f.size, score });
    }
    scored.sort((a, b) => b.score - a.score || a.path.length - b.path.length || a.path.localeCompare(b.path));
    return {
      engine, root, query: String(query || ""),
      totalIndexedFiles: files.length,
      elapsedUs: Math.round((performance.now() - t0) * 1000),
      matches: scored.slice(0, maxResults).map(({ path: p, size }) => ({ path: p, size }))
    };
  }

  async function findSymbols({ query = "", kind = "", pathPrefix = "", maxResults = 50 } = {}) {
    await ensureReady();
    const t0 = performance.now();
    const q = String(query || "").trim().toLowerCase();
    const k = String(kind || "").trim().toLowerCase();
    const pref = String(pathPrefix || "").trim().toLowerCase().replace(/\\/g, "/");
    const scored = [];
    for (const s of symbols) {
      if (k && s.kind !== k) continue;
      if (pref && !s.file.toLowerCase().startsWith(pref)) continue;
      const score = q ? fuzzyScore(s.lower, q) : 1;
      if (score > 0) scored.push({ ...s, score });
    }
    scored.sort((a, b) => b.score - a.score || a.name.length - b.name.length || a.file.localeCompare(b.file));
    return {
      engine, root, query: String(query || ""),
      totalIndexedSymbols: symbols.length,
      elapsedUs: Math.round((performance.now() - t0) * 1000),
      symbols: scored.slice(0, maxResults).map(({ name, kind: sk, file, line }) => ({ name, kind: sk, file, line }))
    };
  }

  function getStats() {
    return { ready, engine, root, fileCount: files.length, symbolCount: symbols.length, lastBuildMs };
  }

  function close() {
    closed = true;
    clearTimeout(debounceTimer);
    try { watcher?.close(); } catch {}
    watcher = null;
  }

  // Trigger async warm-up immediately on creation (non-blocking!)
  rebuild().catch(() => {});

  return { rebuild, ensureReady, notifyFileChanged, locate, findSymbols, getStats, close };
}
