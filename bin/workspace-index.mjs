import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { execFile, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runPool } from "../core/mcp-hub.mjs";
import { isPathInside } from "./policy.mjs";

const REPO_ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const SKIP_DIRS = new Set([
  ".git", "node_modules", ".next", ".nuxt", ".venv", "venv", "__pycache__", "target", ".cache",
  "dist", "build", "vendor", "coverage", ".turbo", ".gradle", ".idea"
]);
const HOME_NOISE_DIRS = new Set([
  "google-cloud-sdk", "Android", "android-sdk", "Library", "Downloads", "Pictures", "Music",
  "Videos", "Movies", "Applications", "snap", "flatpak", "go", "VirtualBox VMs", "Parallels",
  "Dropbox", "OneDrive", "iCloud", "anaconda3", "miniconda3", "miniconda", "mambaforge", "sdk",
  "Steam", "Backups", "Nutstore Files", "ObsidianVault", "Public", "Templates",
  "文档", "下载", "图片", "视频", "音乐"
]);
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

export function defaultNativeInstallPath({ env = process.env, platform = process.platform } = {}) {
  const configDir = path.join(env.APPDATA || path.join(os.homedir(), ".config"), "PrivateDesktopMCP");
  return path.join(configDir, "bin", platform === "win32" ? "pcc-native.exe" : "pcc-native");
}

let cachedNativeBin = undefined;
export function resetNativeBinaryCache() {
  cachedNativeBin = undefined;
}

export function findNativeBinary({ env = process.env, platform = process.platform, force = false } = {}) {
  if (!force && cachedNativeBin !== undefined) return cachedNativeBin;
  const exe = platform === "win32" ? "pcc-native.exe" : "pcc-native";
  const candidates = [
    String(env.PCC_NATIVE_BIN || "").trim(),
    defaultNativeInstallPath({ env, platform }),
    path.join(REPO_ROOT, "native", "pcc-native", "target", "release", exe),
    path.join(REPO_ROOT, "native", "bin", exe)
  ].filter(Boolean);
  for (const c of candidates) {
    try { if (fs.existsSync(c)) { cachedNativeBin = c; return c; } } catch {}
  }
  // Check PATH as final fallback
  try {
    const r = spawnSync(exe, ["version"], { encoding: "utf8", timeout: 1000, windowsHide: true });
    if (!r.error && r.status === 0 && String(r.stdout || "").includes("pcc-native")) {
      cachedNativeBin = exe;
      return exe;
    }
  } catch {}
  cachedNativeBin = null;
  return null;
}

let cachedCargoAvailable = null;
export function hasCargo() {
  if (cachedCargoAvailable !== null) return cachedCargoAvailable;
  try {
    const r = spawnSync("cargo", ["--version"], { encoding: "utf8", timeout: 1500, windowsHide: true });
    cachedCargoAvailable = !r.error && r.status === 0;
  } catch {
    cachedCargoAvailable = false;
  }
  return cachedCargoAvailable;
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

function globToRe(pattern) {
  return new RegExp(`^${String(pattern).replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`);
}

function compileIgnorePatterns(lines = []) {
  const rules = [];
  for (const raw of lines) {
    let line = String(raw || "").trim();
    if (!line || line.startsWith("#") || line.startsWith("!")) continue;
    const dirOnly = line.endsWith("/");
    if (dirOnly) line = line.replace(/\/+$/, "");
    line = line.replace(/^(?:\.\/|\/)+/, "");
    if (!line) continue;
    rules.push({ re: globToRe(line), dirOnly, hasSlash: line.includes("/") });
  }
  return rules;
}

function loadIgnoreRulesForRoot(rootDir, extraPatterns = []) {
  const lines = [...extraPatterns];
  for (const fname of [".pccignore", ".gitignore"]) {
    try {
      const content = fs.readFileSync(path.join(rootDir, fname), "utf8");
      lines.push(...content.split(/\r?\n/));
    } catch {}
  }
  return compileIgnorePatterns(lines);
}

function matchesIgnoreRules(name, rel, isDir, rules) {
  for (const r of rules) {
    if (r.dirOnly && !isDir) continue;
    if (r.hasSlash) {
      if (r.re.test(rel)) return true;
    } else if (r.re.test(name) || r.re.test(rel)) {
      return true;
    }
  }
  return false;
}

function isSameDirAsHome(dirPath, platform = process.platform) {
  try {
    const a = fs.realpathSync(dirPath);
    const b = fs.realpathSync(os.homedir());
    return platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch {
    const a = path.resolve(dirPath);
    const b = path.resolve(os.homedir());
    return platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  }
}

export function loadIndexConfig(configPath) {
  if (!configPath) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(configPath, "utf8"));
    const expandHome = (p) => String(p || "").replace(/^~(?=$|[\\/])/, os.homedir());
    const roots = Array.isArray(parsed?.roots)
      ? parsed.roots.map((r) => path.resolve(expandHome(r))).filter((r) => { try { return fs.statSync(r).isDirectory(); } catch { return false; } })
      : [];
    const ignore = Array.isArray(parsed?.ignore) ? parsed.ignore.map((s) => String(s || "").trim()).filter(Boolean) : [];
    return { roots, ignore };
  } catch {
    return null;
  }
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
 * Supports single or multi-root workspaces, `.pccignore`/`.gitignore`, smart `$HOME` noise filtering,
 * compiled Rust `pcc-native` acceleration (with fast stat-free parallel Node fallback),
 * `fs.watch` + immediate write/edit hooks, and explicit truncation telemetry.
 */
export function createWorkspaceIndex({
  rootDir = process.cwd(),
  roots = null,
  ignorePatterns = [],
  policy = null,
  platform = process.platform,
  watch = true,
  maxFiles = 12000,
  maxSymbols = 20000,
  nativeBin: nativeBinOverride = undefined
} = {}) {
  const uniqueRoots = [];
  const seenRoots = new Set();
  for (const r of (Array.isArray(roots) && roots.length > 0 ? roots : [rootDir])) {
    const resolved = path.resolve(String(r || process.cwd()));
    const key = platform === "win32" ? resolved.toLowerCase() : resolved;
    if (!seenRoots.has(key)) {
      seenRoots.add(key);
      uniqueRoots.push(resolved);
    }
  }
  const multiRoot = uniqueRoots.length > 1;
  const rootEntries = uniqueRoots.map((dir, i) => ({
    dir,
    label: multiRoot ? (path.basename(dir) || `root${i}`) : ""
  }));
  // Disambiguate colliding basenames in multi-root mode
  if (multiRoot) {
    const counts = new Map();
    for (const r of rootEntries) counts.set(r.label, (counts.get(r.label) || 0) + 1);
    const seen = new Map();
    for (const r of rootEntries) {
      if ((counts.get(r.label) || 0) > 1) {
        const n = (seen.get(r.label) || 0) + 1;
        seen.set(r.label, n);
        r.label = `${r.label}#${n}`;
      }
    }
  }
  const primaryRoot = uniqueRoots[0];

  let files = [];
  let symbols = [];
  let engine = "uninitialized";
  let lastBuildMs = 0;
  let filesTruncated = false;
  let symbolsTruncated = false;
  let ready = false;
  let buildPromise = null;
  const watchers = [];
  let debounceTimer = null;
  let closed = false;

  async function scanSingleRoot(entry, fileBudget, symbolBudget, nativeBin) {
    const { dir, label } = entry;
    const prefix = label ? `${label}/` : "";
    const ignoreRules = loadIgnoreRulesForRoot(dir, ignorePatterns);
    const extraRules = compileIgnorePatterns(ignorePatterns);
    const skipHomeNoise = isSameDirAsHome(dir, platform);

    if (nativeBin && fileBudget > 0) {
      try {
        const out = await execNativeJson(nativeBin, ["index", dir, String(fileBudget), String(symbolBudget)]);
        if (out?.ok && Array.isArray(out.files) && Array.isArray(out.symbols)) {
          const filteredFiles = [];
          const allowedRel = new Set();
          for (const f of out.files) {
            if (extraRules.length > 0 && matchesIgnoreRules(path.basename(f.path), f.path, false, extraRules)) continue;
            const full = path.join(dir, f.path);
            if (isProtectedOrOutside(full, policy, platform)) continue;
            allowedRel.add(f.path);
            filteredFiles.push({ path: prefix + f.path, size: f.size || 0 });
          }
          const filteredSymbols = [];
          for (const s of out.symbols) {
            if (!allowedRel.has(s.file)) continue;
            filteredSymbols.push({ name: s.name, kind: s.kind, file: prefix + s.file, line: s.line });
          }
          return {
            engine: "rust-native",
            files: filteredFiles,
            symbols: filteredSymbols,
            filesTruncated: Boolean(out.filesTruncated),
            symbolsTruncated: Boolean(out.symbolsTruncated)
          };
        }
      } catch {}
    }

    // Fast parallel Node.js fallback (zero per-file stat during directory walk!)
    const rawFiles = [];
    let fTrunc = false;
    const queue = [{ dir, rel: "", isTop: true }];
    while (queue.length > 0) {
      if (rawFiles.length >= fileBudget) { fTrunc = true; break; }
      const cur = queue.shift();
      if (isProtectedOrOutside(cur.dir, policy, platform)) continue;
      let dirents;
      try { dirents = await fsp.readdir(cur.dir, { withFileTypes: true }); } catch { continue; }
      for (const d of dirents) {
        if (d.name.startsWith(".")) continue;
        const full = path.join(cur.dir, d.name);
        const rel = cur.rel ? `${cur.rel}/${d.name}` : d.name;
        if (d.isDirectory()) {
          if (SKIP_DIRS.has(d.name)) continue;
          if (skipHomeNoise && cur.isTop && HOME_NOISE_DIRS.has(d.name)) continue;
          if (matchesIgnoreRules(d.name, rel, true, ignoreRules)) continue;
          queue.push({ dir: full, rel, isTop: false });
        } else if (d.isFile()) {
          if (matchesIgnoreRules(d.name, rel, false, ignoreRules)) continue;
          if (isProtectedOrOutside(full, policy, platform)) continue;
          if (rawFiles.length >= fileBudget) { fTrunc = true; break; }
          rawFiles.push({ rel, path: prefix + rel, full, size: 0 });
        }
      }
    }

    const rawSymbols = [];
    let sTrunc = false;
    const codeFiles = rawFiles.filter((f) => CODE_EXTS.has(path.extname(f.rel).toLowerCase()));
    await runPool(codeFiles, 16, async (f) => {
      if (rawSymbols.length >= symbolBudget) { sTrunc = true; return; }
      try {
        const st = await fsp.stat(f.full);
        f.size = st.size;
        if (st.size > 512 * 1024) return;
        const text = await fsp.readFile(f.full, "utf8");
        for (const s of extractSymbolsFromText(text, f.path)) {
          if (rawSymbols.length < symbolBudget) rawSymbols.push(s);
          else { sTrunc = true; break; }
        }
      } catch {}
    });

    return {
      engine: "node-async",
      files: rawFiles.map(({ path: p, size }) => ({ path: p, size })),
      symbols: rawSymbols,
      filesTruncated: fTrunc,
      symbolsTruncated: sTrunc
    };
  }

  async function rebuild() {
    if (closed) return;
    if (buildPromise) return buildPromise;
    buildPromise = (async () => {
      const t0 = performance.now();
      const nativeBin = nativeBinOverride !== undefined ? nativeBinOverride : findNativeBinary({ platform });
      const nextFiles = [];
      const nextSymbols = [];
      let anyRust = false;
      let anyNode = false;
      let fTrunc = false;
      let sTrunc = false;

      for (const entry of rootEntries) {
        const remFiles = Math.max(0, maxFiles - nextFiles.length);
        const remSymbols = Math.max(0, maxSymbols - nextSymbols.length);
        if (remFiles === 0) { fTrunc = true; break; }
        const part = await scanSingleRoot(entry, remFiles, remSymbols, nativeBin);
        if (part.engine === "rust-native") anyRust = true; else anyNode = true;
        if (part.filesTruncated) fTrunc = true;
        if (part.symbolsTruncated) sTrunc = true;
        for (const f of part.files) nextFiles.push({ path: f.path, lower: f.path.toLowerCase(), size: f.size || 0 });
        for (const s of part.symbols) nextSymbols.push({ name: s.name, lower: (s.lower || s.name.toLowerCase()), kind: s.kind, file: s.file, line: s.line });
      }

      files = nextFiles;
      symbols = nextSymbols;
      engine = anyRust && !anyNode ? "rust-native" : anyRust ? "hybrid" : "node-async";
      filesTruncated = fTrunc;
      symbolsTruncated = sTrunc;
      lastBuildMs = Number((performance.now() - t0).toFixed(2));
      ready = true;
    })();
    try { await buildPromise; } finally { buildPromise = null; }
  }

  async function notifyFileChanged(absPath) {
    if (closed) return;
    const resolved = path.resolve(String(absPath || ""));
    const matched = rootEntries.find((entry) => {
      const rel = path.relative(entry.dir, resolved);
      return rel && !rel.startsWith("..") && !path.isAbsolute(rel);
    });
    if (!matched) return;
    const relRaw = path.relative(matched.dir, resolved).replace(/\\/g, "/");
    const relKey = matched.label ? `${matched.label}/${relRaw}` : relRaw;
    if (isProtectedOrOutside(resolved, policy, platform)) return;
    try {
      const st = await fsp.stat(resolved);
      if (!st.isFile()) return;
      const existingIdx = files.findIndex((f) => f.path === relKey);
      const entry = { path: relKey, lower: relKey.toLowerCase(), size: st.size };
      if (existingIdx >= 0) files[existingIdx] = entry;
      else files.push(entry);
      symbols = symbols.filter((s) => s.file !== relKey);
      if (st.size <= 512 * 1024 && CODE_EXTS.has(path.extname(relRaw).toLowerCase())) {
        const text = await fsp.readFile(resolved, "utf8");
        symbols.push(...extractSymbolsFromText(text, relKey));
      }
    } catch {
      files = files.filter((f) => f.path !== relKey);
      symbols = symbols.filter((s) => s.file !== relKey);
    }
  }

  if (watch) {
    for (const entry of rootEntries) {
      const skipHomeNoise = isSameDirAsHome(entry.dir, platform);
      try {
        const w = fs.watch(entry.dir, { recursive: true }, (_ev, filename) => {
          if (closed || !filename) return;
          const firstSeg = String(filename).split(/[\\/]/)[0];
          if (SKIP_DIRS.has(firstSeg) || firstSeg.startsWith(".") || (skipHomeNoise && HOME_NOISE_DIRS.has(firstSeg))) return;
          clearTimeout(debounceTimer);
          debounceTimer = setTimeout(() => { rebuild().catch(() => {}); }, 250);
          debounceTimer.unref?.();
        });
        w.on("error", () => {});
        w.unref?.();
        watchers.push(w);
      } catch {}
    }
  }

  async function ensureReady() {
    if (!ready) await rebuild();
    return getStats();
  }

  async function locate(query = "", { pathPrefix = "", maxResults = 50 } = {}) {
    await ensureReady();
    const t0 = performance.now();
    const q = String(query || "").trim().toLowerCase();
    const pref = String(pathPrefix || "").trim().toLowerCase().replace(/\\/g, "/");
    const scored = [];
    for (const f of files) {
      if (pref && !f.lower.startsWith(pref)) continue;
      const score = fuzzyScore(f.lower, q);
      if (score > 0) scored.push({ path: f.path, size: f.size, score });
    }
    scored.sort((a, b) => b.score - a.score || a.path.length - b.path.length || a.path.localeCompare(b.path));
    return {
      engine, root: primaryRoot, ...(multiRoot ? { roots: uniqueRoots } : {}),
      query: String(query || ""), ...(pref ? { pathPrefix: pref } : {}),
      totalIndexedFiles: files.length,
      truncated: filesTruncated || symbolsTruncated,
      filesTruncated,
      elapsedUs: Math.round((performance.now() - t0) * 1000),
      matches: scored.slice(0, maxResults).map(({ path: p, size }) => (size > 0 ? { path: p, size } : { path: p }))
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
      engine, root: primaryRoot, ...(multiRoot ? { roots: uniqueRoots } : {}),
      query: String(query || ""),
      totalIndexedSymbols: symbols.length,
      truncated: filesTruncated || symbolsTruncated,
      symbolsTruncated,
      elapsedUs: Math.round((performance.now() - t0) * 1000),
      symbols: scored.slice(0, maxResults).map(({ name, kind: sk, file, line }) => ({ name, kind: sk, file, line }))
    };
  }

  function getStats() {
    return {
      ready, engine, root: primaryRoot, roots: uniqueRoots,
      fileCount: files.length, symbolCount: symbols.length,
      truncated: filesTruncated || symbolsTruncated,
      filesTruncated, symbolsTruncated, lastBuildMs
    };
  }

  function close() {
    closed = true;
    clearTimeout(debounceTimer);
    for (const w of watchers) { try { w.close(); } catch {} }
    watchers.length = 0;
  }

  // Trigger async warm-up immediately on creation (non-blocking!)
  rebuild().catch(() => {});

  return { rebuild, ensureReady, notifyFileChanged, locate, findSymbols, getStats, close };
}
