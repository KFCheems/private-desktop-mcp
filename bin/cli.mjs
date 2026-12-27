#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import os from "node:os";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import WebSocket from "ws";
import { ProxyAgent } from "undici";
import { HttpsProxyAgent } from "https-proxy-agent";
import { sendChunkedWsFrame, WS_CHUNK_SIZE } from "../core/mcp-hub.mjs";
import { E2EE_VERSION, E2EE_HEADER, generateE2eeKeyPair, encryptEnvelope, decryptEnvelope, isValidPublicKey } from "../core/e2ee.mjs";
import { resolveProxyForUrl } from "./proxy.mjs";
import { relayAcceptsSharedToken } from "./relay-auth.mjs";
import { logLine, sanitizeText, setStdoutMode, writeFileAtomic } from "./logging.mjs";
import { shortCallId, formatElapsed, loggingOptions } from "./activity.mjs";
import { createPolicy } from "./policy.mjs";
import { createWorkspaceIndex, findNativeBinary, defaultNativeInstallPath, resetNativeBinaryCache, hasCargo, loadIndexConfig } from "./workspace-index.mjs";
import { createTurboEngine, collectMachineContext, hasRipgrep } from "./turbo-engine.mjs";
import { createLocalBridge } from "./local-bridge.mjs";
import { SUPPORTED_CLIENTS, configureMcpClient } from "./client-setup.mjs";
import { DEFAULT_TAILSCALE_HTTPS_PORT, DEFAULT_TAILSCALE_DIRECT_PORT, getTailscaleStatus, buildTailscaleNodeUrls } from "./tailscale.mjs";
import { startTailscaleNodeServer, readIncomingBody, sendJson } from "./tailscale-node.mjs";
import { DEFAULT_HUB_PORT, TailnetMeshHub, startTailnetMeshHubServer } from "./tailscale-hub.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PKG_VERSION = (() => {
  try { return JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")).version || "1.1.0"; }
  catch { return "1.1.0"; }
})();

const DEFAULT_RELAY = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
const HEARTBEAT_INTERVAL_MS = 25000;
const MAX_GATEWAY_LOG_BYTES = 5 * 1024 * 1024;

const parseCsv = (raw) => String(raw || "").split(",").map((s) => s.trim()).filter(Boolean);
const envFlag = (name, def = false) => {
  const v = process.env[name];
  if (v === undefined) return def;
  return def ? !/^(0|false|no)$/i.test(String(v)) : /^(1|true|yes)$/i.test(String(v));
};

function parseArgs(argv) {
  const o = {
    command: "", subarg: "",
    relay: process.env.PCC_RELAY_URL || DEFAULT_RELAY,
    relayExplicit: Boolean(process.env.PCC_RELAY_URL),
    transport: String(process.env.PCC_TRANSPORT || "").trim().toLowerCase(),
    port: Number(process.env.MCP_PORT || 8717),
    hubPort: Number(process.env.PCC_HUB_PORT || DEFAULT_HUB_PORT),
    e2eePort: Number(process.env.PCC_E2EE_PORT || 8722),
    tsHttpsPort: Number(process.env.PCC_TS_HTTPS_PORT || DEFAULT_TAILSCALE_HTTPS_PORT),
    tsDirectPort: Number(process.env.PCC_TS_PORT || DEFAULT_TAILSCALE_DIRECT_PORT),
    tsDirect: envFlag("PCC_TS_DIRECT"), exposeTailscale: false, setupTailscale: false, setupHub: false,
    withLocal: false, withHub: false, withCloud: false, cloudOnly: false, tailscaleOnly: false,
    bridgeTailnet: envFlag("PCC_BRIDGE_TAILNET"), turboEnabled: envFlag("PCC_TURBO", true),
    withDesktopCommander: envFlag("PCC_WITH_DC"), fastOnly: envFlag("PCC_FAST_ONLY"),
    e2ee: envFlag("PCC_E2EE"), e2eeRequired: envFlag("PCC_E2EE_REQUIRED"),
    e2eePubKey: process.env.PCC_E2EE_PUBKEY || "", targetDevice: process.env.PCC_DEVICE || "",
    includeSelf: false, discoverTailscale: true, allowAllTailnetPeers: false,
    defaultDevice: process.env.PCC_DEFAULT_DEVICE || "", sharedToken: process.env.PCC_TAILSCALE_TOKEN || "",
    relayToken: process.env.PCC_RELAY_TOKEN || "", peerToken: process.env.PCC_PEER_TOKEN || "",
    serverName: "", deviceName: os.hostname(), sessionId: process.env.PCC_SESSION_ID || "",
    workspaceDir: process.env.PCC_WORKSPACE_DIR || "", newWorkspace: false, keepCwd: false,
    readonly: envFlag("PCC_READONLY"), dlp: envFlag("PCC_DLP", true),
    autoOpen: true, json: false, dryRun: false, targetClient: "", clientConfigPath: "",
    serversConfig: process.env.PCC_MCP_CONFIG || "",
    allowDirs: String(process.env.PCC_ALLOW_DIRS || "").split(path.delimiter).map((s) => s.trim()).filter(Boolean),
    indexDirs: String(process.env.PCC_INDEX_DIRS || "").split(path.delimiter).map((s) => s.trim()).filter(Boolean),
    allowTools: parseCsv(process.env.PCC_ALLOW_TOOLS), denyTools: parseCsv(process.env.PCC_DENY_TOOLS),
    allowTsUsers: parseCsv(process.env.PCC_ALLOW_TS_USERS), allowTsTags: parseCsv(process.env.PCC_ALLOW_TS_TAGS),
    peerTags: parseCsv(process.env.PCC_PEER_TAGS), staticPeers: parseCsv(process.env.PCC_PEERS)
  };

  const BOOL = {
    "--cloud": ["withCloud", true], "--cloud-only": ["cloudOnly", true], "--tailscale-only": ["tailscaleOnly", true],
    "--local-only": ["tailscaleOnly", true], "--bridge-tailnet": ["bridgeTailnet", true], "--with-hub": ["withHub", true],
    "--with-dc": ["withDesktopCommander", true], "--hub": ["setupHub", true], "--ts-direct": ["tsDirect", true],
    "--expose-tailscale": ["exposeTailscale", true], "--with-local": ["withLocal", true], "--include-self": ["includeSelf", true],
    "--no-discover": ["discoverTailscale", false], "--allow-all-tailnet-peers": ["allowAllTailnetPeers", true],
    "--readonly": ["readonly", true], "--no-dlp": ["dlp", false], "--no-open": ["autoOpen", false],
    "--e2ee": ["e2ee", true], "--e2ee-required": ["e2eeRequired", true],
    "--new-workspace": ["newWorkspace", true], "--ephemeral": ["newWorkspace", true], "--keep-cwd": ["keepCwd", true],
    "--json": ["json", true], "--dry-run": ["dryRun", true]
  };
  const NUM = { "--port": "port", "--hub-port": "hubPort", "--e2ee-port": "e2eePort", "--ts-https-port": "tsHttpsPort", "--ts-port": "tsDirectPort" };
  const STR = {
    "--default-device": "defaultDevice", "--device": "targetDevice", "--pub-key": "e2eePubKey",
    "--token": "sharedToken", "--relay-token": "relayToken",
    "--peer-token": "peerToken", "--server-name": "serverName", "--name": "deviceName",
    "--session": "sessionId", "--tag": "sessionId", "--workspace": "workspaceDir", "--cwd": "workspaceDir",
    "--client": "targetClient", "--config": "clientConfigPath", "--servers": "serversConfig"
  };
  const CSV = { "--allow-tools": "allowTools", "--deny-tools": "denyTools", "--allow-ts-user": "allowTsUsers", "--allow-ts-tag": "allowTsTags", "--peer-tag": "peerTags" };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith("-")) {
      if (!o.command) o.command = arg;
      else if (!o.subarg) o.subarg = arg;
      continue;
    }
    const eq = arg.indexOf("=");
    const flag = eq > 0 ? arg.slice(0, eq) : arg;
    const inlineVal = eq > 0 ? arg.slice(eq + 1) : null;
    const nextVal = () => (inlineVal !== null ? inlineVal : argv[++i] || "");

    if (flag === "--help" || flag === "-h") o.command = "help";
    else if (flag === "--relay") { o.relay = nextVal().replace(/\/+$/, ""); o.relayExplicit = true; }
    else if (flag === "--transport") o.transport = nextVal().trim().toLowerCase();
    else if (flag === "--tailscale") { if (!o.transport) o.transport = "tailscale"; o.setupTailscale = true; }
    else if (flag === "--hybrid") o.transport = "hybrid";
    else if (flag === "--no-turbo") { o.turboEnabled = false; o.withDesktopCommander = true; }
    else if (flag === "--fast-only") { o.fastOnly = true; o.withDesktopCommander = false; }
    else if (flag === "--allow-dir") { const v = nextVal().trim(); if (v) o.allowDirs.push(v); }
    else if (flag === "--index-dir") { const v = nextVal().trim(); if (v) o.indexDirs.push(v); }
    else if (flag === "--peer") { const v = nextVal().trim(); if (v) o.staticPeers.push(v); }
    else if (BOOL[flag]) o[BOOL[flag][0]] = BOOL[flag][1];
    else if (NUM[flag]) o[NUM[flag]] = Number(nextVal());
    else if (STR[flag]) o[STR[flag]] = nextVal();
    else if (CSV[flag]) o[CSV[flag]].push(...parseCsv(nextVal()));
  }

  o.command = o.command || "up";
  if (!o.transport) {
    o.transport = o.command === "serve" ? (o.withCloud ? "hybrid" : "tailscale")
      : o.command === "up" ? (o.tailscaleOnly ? "tailscale" : o.cloudOnly ? "cloudflare" : "hybrid")
      : "cloudflare";
  }
  o.relay = o.relay.replace(/\/+$/, "");
  o.fastOnly = !(!o.fastOnly && (o.withDesktopCommander || Boolean(o.serversConfig) || !o.turboEnabled));
  if (o.e2eeRequired) o.e2ee = true;
  o.peerToken = o.peerToken || o.sharedToken;
  o.deviceName = o.deviceName || "Desktop";
  const cleanSess = String(o.sessionId || "").replace(/[^a-zA-Z0-9._-]/g, "").slice(0, 24);
  o.sessionId = cleanSess || crypto.randomBytes(3).toString("hex");
  o.targetClient = o.targetClient || o.subarg;
  return o;
}

const opts = parseArgs(process.argv.slice(2));
setStdoutMode(opts.json ? "json" : "text");
const { trace, debug } = loggingOptions(process.argv.slice(2));
const configDir = path.join(process.env.APPDATA || path.join(os.homedir(), ".config"), "PrivateDesktopMCP");
const configPath = path.join(configDir, "device.json");
const e2eeKeyPath = path.join(configDir, "e2ee-key.json");
const indexConfigPath = path.join(configDir, "index.json");
const hubStatePath = path.join(configDir, "hub-state.json");
const gatewayLogPath = path.join(configDir, "logs", "gateway.log");
const localBaseUrl = `http://127.0.0.1:${opts.port}/mcp`;
const localGatewayToken = crypto.randomBytes(32).toString("hex");
const policy = createPolicy({
  readonly: opts.readonly, allowTools: opts.allowTools, denyTools: opts.denyTools,
  allowDirs: opts.allowDirs, protectedDirs: [configDir], protectedFileExceptions: [indexConfigPath], dlp: opts.dlp
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let stopping = false;
let resolveStop;
const stopPromise = new Promise((r) => { resolveStop = r; });

let currentProxy = null;
let proxyCheckedAt = 0;
let lastProxyNotice = "";
const agents = new Map();

function remoteTransport() {
  if (!currentProxy || Date.now() - proxyCheckedAt > 10000) {
    currentProxy = resolveProxyForUrl(opts.relay);
    proxyCheckedAt = Date.now();
    if (currentProxy.mode === "unsupported") throw Error(currentProxy.reason + " (use an HTTP/Mixed port via system settings or HTTPS_PROXY)");
    const notice = currentProxy.mode === "proxy" ? `🌐 Proxy: ${currentProxy.source} (${currentProxy.description})`
      : currentProxy.mode === "unavailable" ? `⚠️ Proxy detection unavailable: ${currentProxy.reason}; trying direct`
      : `🌐 Direct connection (${currentProxy.source})`;
    if (notice !== lastProxyNotice) {
      logLine(currentProxy.mode === "unavailable" ? "warn" : "info", notice);
      lastProxyNotice = notice;
    }
  }
  if (currentProxy.mode !== "proxy") return {};
  if (!agents.has(currentProxy.url)) {
    agents.set(currentProxy.url, { dispatcher: new ProxyAgent(currentProxy.url), wsAgent: new HttpsProxyAgent(currentProxy.url) });
  }
  return agents.get(currentProxy.url);
}

let child = null;
let gatewayHealthy = false;
let gatewayRestartCount = 0;
let gatewayRestartPromise = null;
let socket = null;
let tailscaleNodeHandle = null;
let tailnetHubHandle = null;
let activeCreds = null;
let connectionAttempt = 0;
let connectedSince = 0;
let sessionCalls = 0;
let sessionFails = 0;
let lastError = "";
const inflightControllers = new Map();

const hubBaseOptions = () => ({
  version: PKG_VERSION, statePath: hubStatePath, staticPeers: opts.staticPeers, peerToken: opts.peerToken,
  tsHttpsPort: opts.tsHttpsPort, tsDirectPort: opts.tsDirectPort, preferDirect: opts.tsDirect,
  discoverTailscale: opts.discoverTailscale, includeSelfPeer: opts.includeSelf, peerTags: opts.peerTags,
  allowAllTailnetPeers: opts.allowAllTailnetPeers, defaultDevice: opts.defaultDevice
});

const readSavedE2eeKey = () => {
  try {
    const k = JSON.parse(fs.readFileSync(e2eeKeyPath, "utf8"));
    return isValidPublicKey(k?.publicKey) && typeof k?.privateKeyPkcs8 === "string" ? k : null;
  } catch { return null; }
};
async function loadOrCreateE2eeKeyPair() {
  const existing = readSavedE2eeKey();
  if (existing) return existing;
  const created = await generateE2eeKeyPair();
  writeFileAtomic(e2eeKeyPath, JSON.stringify(created, null, 2), { mode: 0o600 });
  return created;
}

function isGenericLaunchDir(dirPath) {
  const resolved = path.resolve(dirPath || process.cwd());
  const home = path.resolve(os.homedir());
  const rootDir = path.parse(resolved).root;
  const tmp = path.resolve(os.tmpdir());
  const norm = (p) => (process.platform === "win32" ? p.toLowerCase() : p);
  const r = norm(resolved);
  if (r === norm(home) || r === norm(rootDir) || r === norm(tmp)) return true;
  if (process.platform === "win32" && r.endsWith("\\windows\\system32")) return true;
  return false;
}

const isDaemonCommand = ["up", "serve", "connect"].includes(opts.command) || (opts.command === "hub" && opts.withLocal);
const autoWorkspacesRoot = path.join(os.homedir(), ".pcc", "workspaces");
const tailscaleLockPath = path.join(configDir, "tailscale-node.lock");
let autoWorkspaceCreated = false;
let autoWorkspacePath = "";
let ownsTailscaleLock = false;
if (isDaemonCommand) {
  let targetWorkspace = "";
  if (opts.workspaceDir) {
    targetWorkspace = path.resolve(opts.workspaceDir.replace(/^~(?=$|[\\/])/, os.homedir()));
  } else if (opts.newWorkspace) {
    targetWorkspace = path.join(autoWorkspacesRoot, `ws-${opts.sessionId}`);
    autoWorkspaceCreated = true;
    autoWorkspacePath = targetWorkspace;
  }
  if (targetWorkspace) {
    try {
      fs.mkdirSync(targetWorkspace, { recursive: true });
      process.chdir(targetWorkspace);
    } catch (err) {
      logLine("warn", `⚠️ Could not switch to workspace ${targetWorkspace}: ${sanitizeText(err?.message || err, 120)}`);
      autoWorkspaceCreated = false;
      autoWorkspacePath = "";
    }
  }
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (e) { return e?.code === "EPERM"; }
}

function readTailscaleLock() {
  try { return JSON.parse(fs.readFileSync(tailscaleLockPath, "utf8")); } catch { return null; }
}

function acquireTailscaleLock() {
  const existing = readTailscaleLock();
  if (existing && existing.pid !== process.pid && isPidAlive(existing.pid)) {
    return { acquired: false, owner: existing };
  }
  try {
    writeFileAtomic(tailscaleLockPath, JSON.stringify({ pid: process.pid, sessionId: opts.sessionId, port: opts.tsHttpsPort, startedAt: new Date().toISOString() }, null, 2));
    ownsTailscaleLock = true;
  } catch {}
  return { acquired: true, owner: null };
}

function releaseTailscaleLock() {
  if (!ownsTailscaleLock) return;
  ownsTailscaleLock = false;
  try {
    const existing = readTailscaleLock();
    if (!existing || existing.pid === process.pid) fs.rmSync(tailscaleLockPath, { force: true });
  } catch {}
}

function cleanupEmptyAutoWorkspace() {
  if (!autoWorkspaceCreated || !autoWorkspacePath) return false;
  try {
    const entries = fs.readdirSync(autoWorkspacePath);
    if (entries.length === 0) {
      try { process.chdir(os.homedir()); } catch {}
      fs.rmdirSync(autoWorkspacePath);
      logLine("info", `🧹 Removed empty auto workspace: ${autoWorkspacePath}`);
      autoWorkspaceCreated = false;
      return true;
    }
  } catch {}
  return false;
}

const e2eeKeyPair = opts.e2ee && isDaemonCommand ? await loadOrCreateE2eeKeyPair() : null;
const indexCfg = isDaemonCommand ? loadIndexConfig(indexConfigPath) : null;
const resolvedIndexRoots = opts.indexDirs.length > 0
  ? opts.indexDirs
  : (indexCfg?.roots?.length > 0
    ? [...indexCfg.roots, ...(autoWorkspaceCreated ? [process.cwd()] : [])]
    : (policy.allowDirs.length > 0 ? policy.allowDirs : [process.cwd()]));
const workspaceIndex = opts.turboEnabled && isDaemonCommand
  ? createWorkspaceIndex({ roots: resolvedIndexRoots, ignorePatterns: indexCfg?.ignore || [], policy, watch: true })
  : null;

const tailnetBridgeHub = opts.bridgeTailnet ? new TailnetMeshHub(hubBaseOptions()) : null;
let localBridge = null;

const turboEngine = opts.turboEnabled
  ? createTurboEngine({
      policy, fastPathStandardTools: true, tailnetBridgeHub, workspaceIndex,
      getHistory: (limit) => localBridge?.getHistory?.(limit) || [],
      fallbackForwarder: async ({ tool, arguments: args, signal }) => {
        if (!gatewayHealthy) return { ok: false, error: `Upstream gateway still warming up for tool "${tool}"` };
        const res = await localBridge.forwardRequest({
          method: "POST", headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: `batch-fb-${crypto.randomUUID()}`, method: "tools/call", params: { name: tool, arguments: args } }),
          signal
        });
        let parsed = null;
        try { parsed = JSON.parse(res.body || "{}"); } catch {}
        const isErr = res.status >= 400 || Boolean(parsed?.error) || Boolean(parsed?.result?.isError);
        return {
          ok: !isErr,
          ...(parsed?.result?.structuredContent !== undefined
            ? { structuredContent: parsed.result.structuredContent }
            : { text: parsed?.result?.content?.[0]?.text || parsed?.error?.message || res.body?.slice(0, 4000) })
        };
      }
    })
  : null;

localBridge = createLocalBridge({
  localBaseUrl, localGatewayToken, policy, isGatewayHealthy: () => gatewayHealthy, turboEngine, version: PKG_VERSION,
  e2eeKeyPair, e2eeRequired: opts.e2eeRequired,
  historyFilePath: isDaemonCommand ? path.join(configDir, "tool-history.jsonl") : "",
  getExtraSecrets: () => [activeCreds?.token || "", opts.sharedToken || "", opts.relayToken || "", opts.peerToken || "", e2eeKeyPair?.privateKeyPkcs8 || ""],
  debug, trace, inflightControllers,
  onStats: ({ failed }) => { sessionCalls++; if (failed) sessionFails++; }
});

function collectEnrichedContext() {
  const base = collectMachineContext();
  const idx = turboEngine?.getIndexStats?.();
  return idx
    ? { ...base, indexedFiles: idx.fileCount, indexedSymbols: idx.symbolCount, indexTruncated: Boolean(idx.truncated), nativeEngine: idx.engine }
    : { ...base, nativeEngine: findNativeBinary() ? "rust-native" : "node-async" };
}

async function pushToolManifest(ws, { refreshFromGateway = false } = {}) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  try {
    const tools = await localBridge.getToolManifest({ refreshFromGateway });
    const context = collectEnrichedContext();
    if (tools.length > 0 && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({
        kind: "manifest", tools, context, turbo: Boolean(turboEngine),
        gatewayReady: gatewayHealthy || Boolean(turboEngine),
        ...(e2eeKeyPair?.publicKey ? { e2eePublicKey: e2eeKeyPair.publicKey } : {})
      }));
      if (debug) logLine("debug", `⚡ Pushed ${tools.length} tools + Turn-0 workspace context to edge cache`);
    }
  } catch {}
}

const saved = () => { try { return JSON.parse(fs.readFileSync(configPath, "utf8")); } catch { return null; } };
const store = (x) => writeFileAtomic(configPath, JSON.stringify(x, null, 2), { mode: 0o600 });
const forget = () => { try { fs.unlinkSync(configPath); } catch {} };

function rotateLogIfNeeded(filePath) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  try {
    if (fs.statSync(filePath).size >= MAX_GATEWAY_LOG_BYTES) {
      try { fs.unlinkSync(filePath + ".1"); } catch {}
      fs.renameSync(filePath, filePath + ".1");
    }
  } catch {}
}

function tryOpenBrowser(url) {
  if (!opts.autoOpen || !process.stdout.isTTY || process.env.CI) return;
  try {
    const [cmd, args] = process.platform === "win32" ? ["cmd.exe", ["/c", "start", "", url]]
      : process.platform === "darwin" ? ["open", [url]] : ["xdg-open", [url]];
    const p = spawn(cmd, args, { stdio: "ignore", detached: true, windowsHide: true });
    p.on("error", () => {});
    p.unref();
  } catch {}
}

function reportDevice(creds, { tsNode = null, hubHandle = null } = {}) {
  const ctx = collectEnrichedContext();
  logLine("info", "━━━━━━━━━━━━━━━━ PCC TURBO READY ━━━━━━━━━━━━━━━━━");
  logLine("info", `Computer: ${opts.deviceName} | User: ${ctx.username || os.userInfo().username} | OS: ${process.platform}/${process.arch} | Node: ${process.version}`);
  logLine("info", `Workspace: ${ctx.cwd}${autoWorkspaceCreated ? " (auto-created)" : ""}${ctx.gitBranch ? ` (git: ${ctx.gitBranch})` : ""}${ctx.indexedFiles ? ` | Index: ${ctx.indexedFiles} files, ${ctx.indexedSymbols || 0} symbols (${ctx.nativeEngine}${ctx.indexTruncated ? ", TRUNCATED" : ""})` : ""}`);
  if (creds?.deviceId) {
    logLine("info", `Gemini / Cloud MCP URL: ${opts.relay}/mcp  (OAuth Client ID/Secret: leave blank)`);
    logLine("info", `Device ID: ${creds.deviceId} | Session: ${opts.deviceName}#${opts.sessionId}`);
  }
  if (e2eeKeyPair?.publicKey) {
    logLine("info", `E2EE Blind Relay (${opts.e2eeRequired ? "REQUIRED" : "ENABLED"}): ${e2eeKeyPair.publicKey}`);
  }
  if (tsNode) logLine("info", `Tailscale P2P (${tsNode.mode}): ${tsNode.endpointUrl}`);
  if (hubHandle) logLine("info", `Tailnet Mesh Hub (${hubHandle.mode}): ${hubHandle.endpointUrl}`);
  logLine("info", `Engine: ${turboEngine ? `TURBO In-Process (${ctx.nativeEngine || (hasRipgrep() ? "ripgrep+native" : "native-async")}, 0 external processes)` : "Gateway-Only"}${opts.fastOnly ? "" : ` + Desktop Commander (${gatewayHealthy ? "READY" : "warming up"})`}${opts.bridgeTailnet ? " + Cloud-to-Tailnet Bridge" : ""}`);
  logLine("info", `Mode: ${trace ? "TRACE" : debug ? "DEBUG" : "LIVE"} | Policy: ${policy.readonly ? "READONLY" : "FULL"} | DLP: ${policy.dlp ? "ON" : "OFF"}${policy.allowDirs.length ? " | AllowDirs: " + policy.allowDirs.length : ""}`);
  logLine("info", "Return to Gemini Web or your AI client; keep this terminal running. Ctrl+C to stop.");
  logLine("info", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
}

let relayTokenWithheldNoticed = false;
function relayAuthHeaders(extra = {}) {
  const headers = { ...extra };
  const rTok = String(opts.relayToken || "").trim();
  const sTok = String(opts.sharedToken || "").trim();
  const token = rTok || (relayAcceptsSharedToken(opts.relay) ? sTok : "");
  if (token) headers.authorization = "Bearer " + token;
  else if (sTok && !rTok && !relayTokenWithheldNoticed) {
    relayTokenWithheldNoticed = true;
    logLine("warn", `Tailscale bearer token withheld: ${opts.relay} is not on the tailnet. Pass --relay-token if this relay requires a bearer.`);
  }
  return headers;
}

async function post(route, data) {
  const { dispatcher } = remoteTransport();
  const r = await fetch(opts.relay + route, {
    method: "POST", headers: relayAuthHeaders({ "content-type": "application/json" }),
    body: JSON.stringify(data), signal: AbortSignal.timeout(12000), ...(dispatcher ? { dispatcher } : {})
  });
  const j = await r.json();
  if (!r.ok) throw Error(j.error || "HTTP " + r.status);
  return j;
}

async function pair() {
  const v = await post("/relay/pair/start", { name: opts.deviceName });
  logLine("info", "🔑 New device pairing requested");
  if (opts.json) {
    console.log(JSON.stringify({ event: "pairing_required", deviceName: opts.deviceName, code: v.code, approvalUrl: v.approvalUrl, pairId: v.pairId, expiresIn: v.expiresIn || 3600 }));
  } else {
    console.log(`\nNEW DEVICE: ${opts.deviceName}\nPAIRING CODE: ${v.code}\nPlease visit ${v.approvalUrl} and approve the matching code.\nWaiting for approval (60 minutes)...\n`);
  }
  tryOpenBrowser(v.approvalUrl);
  for (let i = 0; i < 720 && !stopping; i++) {
    await sleep(5000);
    let r;
    try { r = await post("/relay/pair/poll", { pairId: v.pairId, proof: v.proof }); }
    catch (e) { if (/expired|invalid/i.test(e.message)) throw e; continue; }
    if (r.status === "approved") {
      const credentials = { deviceId: r.deviceId, token: r.token };
      store(credentials);
      logLine("info", "✅ Device approved; credentials saved locally.");
      if (opts.json) console.log(JSON.stringify({ event: "pairing_approved", deviceId: r.deviceId, deviceName: opts.deviceName }));
      return credentials;
    }
  }
  throw Error("Pairing timed out. Re-run the command.");
}

async function portOpen(withToken = false) {
  const r = await fetch(withToken ? `http://127.0.0.1:${opts.port}/healthz` : localBaseUrl, {
    ...(withToken ? { headers: { authorization: "Bearer " + localGatewayToken } } : {}),
    signal: AbortSignal.timeout(1500)
  });
  return withToken ? r.status === 200 : r.status > 0;
}

function abortAllInflight(reason) {
  for (const [id, c] of inflightControllers) { inflightControllers.delete(id); try { c.abort(new Error(reason)); } catch {} }
}

async function startGateway({ checkOccupied = true, background = false } = {}) {
  if (opts.fastOnly) {
    logLine("info", "⚡ Native Turbo Engine ready (<30ms, zero external gateway processes; pass --with-dc for legacy Desktop Commander)");
    return;
  }
  if (!Number.isInteger(opts.port) || opts.port < 1024 || opts.port > 65535) throw Error("Invalid port: " + opts.port);
  if (checkOccupied) {
    try { if (await portOpen(false)) throw Error(`Port ${opts.port} is already occupied. Stop the other MCP gateway or pass --port <port>.`); }
    catch (e) { if (/occupied/.test(e.message)) throw e; }
  }
  logLine("info", `${background ? "🚀 Warming up Desktop Commander gateway in background" : "🚀 Starting local MCP gateway (Desktop Commander"}${opts.serversConfig ? " + extra servers" : ""}${background ? "..." : ")..."}`);
  rotateLogIfNeeded(gatewayLogPath);
  const fd = fs.openSync(gatewayLogPath, "a", 0o600);
  const spawned = spawn(process.execPath, [path.join(root, "gateway.mjs")], {
    cwd: root, stdio: ["ignore", fd, fd], windowsHide: true,
    env: { ...process.env, MCP_PORT: String(opts.port), MCP_LOCAL_TOKEN: localGatewayToken, ...(opts.serversConfig ? { PCC_MCP_CONFIG: path.resolve(opts.serversConfig) } : {}) }
  });
  fs.closeSync(fd);
  child = spawned;
  gatewayHealthy = false;
  logLine("info", `Gateway PID: ${spawned.pid} | diagnostic log: ${gatewayLogPath}`);

  spawned.on("exit", (code, signal) => {
    if (child === spawned) child = null;
    const wasHealthy = gatewayHealthy;
    gatewayHealthy = false;
    abortAllInflight("Local MCP gateway exited unexpectedly");
    if (stopping) return;
    logLine("error", `⚠️ Local MCP gateway exited unexpectedly (code=${code ?? "null"}, signal=${signal ?? "none"})`);
    if (wasHealthy) scheduleGatewayRestart();
  });

  const waitReady = async () => {
    for (let i = 0; i < 40 && !stopping; i++) {
      if (spawned.exitCode !== null) throw Error("Gateway exited unexpectedly. See " + gatewayLogPath);
      try {
        if (await portOpen(true)) {
          gatewayHealthy = true; gatewayRestartCount = 0;
          logLine("info", `🔌 Local MCP gateway ready (127.0.0.1:${opts.port})`);
          if (socket?.readyState === WebSocket.OPEN) pushToolManifest(socket, { refreshFromGateway: true }).catch(() => {});
          return;
        }
      } catch {}
      await sleep(500);
    }
    if (!stopping) throw Error(`Gateway failed to listen on port ${opts.port}.`);
  };

  if (background) { waitReady().catch((e) => { if (!stopping) logLine("warn", "⚠️ Background gateway warm-up warning: " + sanitizeText(e.message, 180)); }); return; }
  await waitReady();
}

function scheduleGatewayRestart() {
  if (stopping || gatewayRestartPromise || opts.fastOnly) return;
  const delayMs = Math.min(30000, 1000 * 2 ** Math.min(4, ++gatewayRestartCount - 1));
  logLine("warn", `🔄 Restarting local MCP gateway in ${Math.ceil(delayMs / 1000)}s (restart #${gatewayRestartCount})...`);
  gatewayRestartPromise = (async () => {
    await sleep(delayMs);
    if (stopping) return;
    try { await startGateway({ checkOccupied: false }); logLine("info", "✅ Local MCP gateway recovered."); }
    catch (e) { logLine("error", "Local MCP gateway restart failed: " + sanitizeText(e.message, 200)); }
    finally { gatewayRestartPromise = null; if (!stopping && !gatewayHealthy && !child) scheduleGatewayRestart(); }
  })();
}

function stopGateway() {
  gatewayHealthy = false;
  abortAllInflight("Connector shutting down");
  try { workspaceIndex?.close?.(); } catch {}
  try { turboEngine?.shutdown?.(); } catch {}
  if (child?.pid) {
    if (process.platform === "win32") spawnSync("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true, timeout: 8000 });
    else try { child.kill("SIGTERM"); } catch {}
    child = null;
  }
}

async function connectWs(creds, { onHealthy, tsNode = null, hubHandle = null } = {}) {
  return new Promise((resolve) => {
    const { wsAgent } = remoteTransport();
    const attempt = ++connectionAttempt;
    const opening = Date.now();
    logLine("info", `🌐 Connecting to Cloudflare relay (attempt #${attempt})...`);

    const ws = new WebSocket(opts.relay.replace(/^https:/, "wss:").replace(/^http:/, "ws:") + "/relay/ws", {
      headers: {
        Authorization: "Bearer " + creds.token, "X-Device-ID": creds.deviceId,
        "X-Session-ID": opts.sessionId,
        "X-Device-Platform": process.platform, "X-Device-Arch": process.arch,
        "X-Device-Node": process.version, "X-Device-Version": PKG_VERSION,
        "X-Device-Mode": policy.readonly ? "READONLY" : "FULL"
      },
      perMessageDeflate: true, handshakeTimeout: 15000, ...(wsAgent ? { agent: wsAgent } : {})
    });
    socket = ws;

    let status = 0;
    let awaitingPong = false;
    let heartbeatTimer = null;
    let healthyTimer = null;
    const incomingChunked = new Map();
    const clearTimers = () => { clearInterval(heartbeatTimer); clearTimeout(healthyTimer); heartbeatTimer = healthyTimer = null; };

    const handleRpcRequest = (reqMsg) => {
      let streamSeq = 0;
      let streaming = false;
      localBridge.forwardRequest({
        id: reqMsg.id, method: reqMsg.method || "POST", headers: reqMsg.headers || {}, body: reqMsg.body || "",
        timeoutMs: 70000, maxBytes: 16 * 1024 * 1024,
        onStreamStart: ({ status: st, headers: h, stream }) => {
          if (ws.readyState !== WebSocket.OPEN) return;
          streaming = true;
          ws.send(JSON.stringify({ kind: "response_start", id: reqMsg.id, status: st || 200, headers: h || {}, stream: Boolean(stream) }));
        },
        onStreamChunk: (chunk) => {
          if (ws.readyState !== WebSocket.OPEN) return;
          ws.send(JSON.stringify({ kind: "response_chunk", id: reqMsg.id, seq: streamSeq++, data: String(chunk || "") }));
        },
        onStreamEnd: () => {
          if (ws.readyState !== WebSocket.OPEN) return;
          ws.send(JSON.stringify({ kind: "response_end", id: reqMsg.id, totalSeq: streamSeq }));
        }
      })
        .then((r) => {
          if (streaming || r.streamed || ws.readyState !== WebSocket.OPEN) return;
          sendChunkedWsFrame(ws, { id: reqMsg.id, status: r.status, headers: r.headers }, r.body, {
            singleKind: "response", startKind: "response_start", chunkKind: "response_chunk", endKind: "response_end", chunkSize: WS_CHUNK_SIZE
          });
        })
        .catch((e) => logLine("error", "Request handler: " + sanitizeText(e.message, 240)));
    };

    ws.on("open", () => {
      connectedSince = Date.now(); sessionCalls = 0; sessionFails = 0; lastError = ""; awaitingPong = false;
      healthyTimer = setTimeout(() => { if (ws.readyState === WebSocket.OPEN) onHealthy?.(); }, 10000);
      healthyTimer.unref?.();
      heartbeatTimer = setInterval(() => {
        if (ws.readyState !== WebSocket.OPEN) return;
        if (awaitingPong) { logLine("warn", "⚠️ Relay heartbeat timed out; forcing reconnect..."); clearTimers(); try { ws.terminate(); } catch {} return; }
        awaitingPong = true;
        try { ws.ping(); } catch { try { ws.terminate(); } catch {} }
      }, HEARTBEAT_INTERVAL_MS);
      heartbeatTimer.unref?.();
      pushToolManifest(ws, { refreshFromGateway: gatewayHealthy }).catch(() => {});
      logLine("info", "✅ Cloudflare relay connected in " + formatElapsed(Date.now() - opening));
      reportDevice(creds, { tsNode, hubHandle });
      const msg = "CONNECTED. Your AI client can now use this device. Ctrl+C to disconnect.";
      if (opts.json) console.error(msg); else console.log(msg);
    });
    ws.on("pong", () => { awaitingPong = false; });
    ws.on("unexpected-response", (_req, res) => { status = res.statusCode; res.resume(); lastError = "HTTP " + status; logLine("error", "Relay handshake rejected: HTTP " + status); });
    ws.on("message", (data) => {
      awaitingPong = false;
      const text = String(data);
      if (text === "pong") return;
      let m;
      try { m = JSON.parse(text); } catch { return; }
      if (m.kind === "pong") { awaitingPong = false; return; }
      if (m.kind === "ping" && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ kind: "pong", id: m.id, sessionId: opts.sessionId, uptimeMs: connectedSince ? Date.now() - connectedSince : 0, gatewayReady: gatewayHealthy || Boolean(turboEngine), turboReady: Boolean(turboEngine), mode: policy.readonly ? "READONLY" : "FULL", version: PKG_VERSION }));
        return;
      }
      if (m.kind === "shutdown") {
        logLine("warn", `🛑 Remote shutdown requested: ${sanitizeText(m.reason || "relay control", 120)}`);
        stopping = true;
        stopGateway();
        releaseTailscaleLock();
        cleanupEmptyAutoWorkspace();
        try { ws.close(1000, "Remote shutdown"); } catch {}
        setTimeout(() => process.exit(0), 100).unref?.();
        return;
      }
      if (m.kind === "cancel" && m.id) {
        incomingChunked.delete(m.id);
        const ctrl = inflightControllers.get(m.id);
        if (ctrl) { logLine("warn", `🛑 [${shortCallId(m.id)}] Aborting in-flight call`); try { ctrl.abort(new Error("Cancelled by client")); } catch {} }
        return;
      }
      if (m.kind === "request") {
        handleRpcRequest(m);
        return;
      }
      if (m.kind === "request_start" && m.id) {
        incomingChunked.set(m.id, { id: m.id, method: m.method || "POST", headers: m.headers || {}, chunks: [], totalBytes: 0 });
        return;
      }
      if (m.kind === "request_chunk" && m.id && incomingChunked.has(m.id)) {
        const entry = incomingChunked.get(m.id);
        const piece = String(m.data || "");
        entry.totalBytes += piece.length;
        if (entry.totalBytes > 16 * 1024 * 1024) {
          incomingChunked.delete(m.id);
          if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ kind: "response", id: m.id, status: 413, headers: { "content-type": "application/json" }, body: '{"error":"Chunked request exceeded 16 MiB limit"}' }));
          return;
        }
        entry.chunks.push(piece);
        return;
      }
      if (m.kind === "request_end" && m.id && incomingChunked.has(m.id)) {
        const entry = incomingChunked.get(m.id);
        incomingChunked.delete(m.id);
        handleRpcRequest({ id: entry.id, method: entry.method, headers: entry.headers, body: entry.chunks.join("") });
      }
    });
    ws.on("error", (e) => { lastError = sanitizeText(e.message, 180); logLine("error", "Relay network error: " + lastError); });
    ws.on("close", (code, reason) => {
      clearTimers(); incomingChunked.clear(); socket = null;
      logLine("warn", `🔌 Relay disconnected | code=${code} | session uptime=${connectedSince ? formatElapsed(Date.now() - connectedSince) : "not established"} | calls=${sessionCalls} | failures=${sessionFails}`);
      if (lastError) logLine("warn", "    ↳ Last network error: " + lastError);
      if (reason?.length) logLine("warn", "    ↳ Close reason: " + sanitizeText(reason.toString(), 100));
      connectedSince = 0;
      resolve({ unauthorized: status === 401 || code === 1008 });
    });
  });
}

function summarizeTailscale(ts) {
  if (!ts) return { installed: false, running: false };
  const urls = ts.running ? buildTailscaleNodeUrls(ts, { httpsPort: opts.tsHttpsPort, directPort: opts.tsDirectPort }) : {};
  const onlinePeers = (ts.peers || []).filter((p) => p.online);
  return {
    installed: Boolean(ts.installed), running: Boolean(ts.running), backendState: ts.backendState || "Unknown",
    magicDnsSuffix: ts.magicDnsSuffix || "", httpsEnabled: Boolean(ts.httpsEnabled),
    self: ts.self ? { hostName: ts.self.hostName, dnsName: ts.self.dnsName, ipv4: ts.self.ipv4, os: ts.self.os, loginName: ts.self.loginName, isTagged: ts.self.isTagged } : null,
    onlinePeersCount: onlinePeers.length, sameUserOnlinePeersCount: onlinePeers.filter((p) => p.isSameUser).length,
    suggestedNodeUrl: urls.preferredMcpUrl || null, error: ts.error || null
  };
}

function baseDiagSnapshot() {
  const creds = saved();
  const e2eeSaved = readSavedE2eeKey();
  const nativeBinPath = findNativeBinary();
  const cargoAvailable = hasCargo();
  const nativeHint = !nativeBinPath && cargoAvailable
    ? "Cargo detected; run `npx --yes @juexibobi/private-desktop-mcp@latest build-native` (or `pcc build-native`) to compile the ~1ms Rust accelerator."
    : null;
  return {
    creds,
    version: PKG_VERSION,
    runtime: { node: process.version, platform: process.platform, arch: process.arch },
    turbo: { enabled: opts.turboEnabled, ripgrep: hasRipgrep(), nativeRust: Boolean(nativeBinPath), nativeBinaryPath: nativeBinPath || null, cargoAvailable, ...(nativeHint ? { nativeHint } : {}) },
    e2ee: { enabled: opts.e2ee, required: opts.e2eeRequired, configured: Boolean(e2eeSaved), publicKey: e2eeSaved?.publicKey || null },
    relay: opts.relay,
    paired: Boolean(creds?.deviceId),
    deviceId: creds?.deviceId ? String(creds.deviceId).slice(0, 8) + "…" : null,
    tailscale: summarizeTailscale(getTailscaleStatus()),
    policy: { readonly: policy.readonly, dlp: policy.dlp, allowDirsCount: policy.allowDirs.length }
  };
}

async function runDoctor() {
  const tsOnly = opts.transport === "tailscale", base = baseDiagSnapshot();
  let healthy = true, proxyInfo = { mode: "direct", source: "tailscale-bypass" }, transport = {};
  if (!tsOnly) {
    try {
      const p = resolveProxyForUrl(opts.relay);
      proxyInfo = { mode: p.mode, source: p.source, description: p.description || "", reason: p.reason || "" };
      if (p.mode === "unsupported") healthy = false;
      else if (p.mode === "proxy") transport = { dispatcher: new ProxyAgent(p.url) };
    } catch (e) { proxyInfo = { mode: "error", source: "system", reason: e.message }; healthy = false; }
  }
  let relayStatus = tsOnly ? { ok: true, skipped: true } : { ok: false };
  if (!tsOnly) {
    try {
      const t0 = Date.now(), res = await fetch(opts.relay + "/relay/status", { headers: relayAuthHeaders(), signal: AbortSignal.timeout(8000), ...transport }), body = await res.json();
      relayStatus = { ok: res.ok && Boolean(body?.ok), httpStatus: res.status, latencyMs: Date.now() - t0, workerVersion: body?.version || "unknown", protocol: body?.protocol || 1, features: Array.isArray(body?.features) ? body.features : [] };
      if (!relayStatus.ok) healthy = false;
    } catch (e) { relayStatus = { ok: false, error: sanitizeText(e.message, 140) }; healthy = false; }
  }
  const ts = base.tailscale;
  if ((opts.transport === "tailscale" || opts.transport === "hybrid") && !ts.running) healthy = false;
  let localHttpStatus = 0;
  try { localHttpStatus = (await fetch(localBaseUrl, { signal: AbortSignal.timeout(1500) })).status; } catch {}
  const localPortOccupied = localHttpStatus > 0;
  const recommendedTransports = [...(ts.running && relayStatus.ok && !relayStatus.skipped ? ["up"] : []), ...(ts.running ? ["tailscale", "hub"] : []), ...(relayStatus.ok && !relayStatus.skipped ? ["cloudflare"] : [])];
  if (opts.json) {
    const { creds: _, ...pub } = base;
    console.log(JSON.stringify({ ok: healthy, ...pub, transport: opts.transport, proxy: proxyInfo, relayStatus, recommendedTransports, localPort: opts.port, localPortOccupied }, null, 2));
  } else {
    console.log(`Private Desktop MCP Doctor (v${PKG_VERSION})\n${"─".repeat(48)}`);
    console.log(`Node.js: ${process.version} (${process.platform}/${process.arch}) | Turbo: ${opts.turboEnabled ? (base.turbo.nativeRust ? "rust-native" : hasRipgrep() ? "ripgrep+node-async" : "node-async") : "disabled"}`);
    if (base.turbo.nativeHint) console.log(`💡 Native Rust: ${base.turbo.nativeHint}`);
    console.log(`Relay: ${opts.relay} | Proxy: ${proxyInfo.mode} (${proxyInfo.source})`);
    if (!relayStatus.skipped) console.log(relayStatus.ok ? `Relay Status: OK (HTTP ${relayStatus.httpStatus}, ${relayStatus.latencyMs}ms, worker v${relayStatus.workerVersion})` : `Relay Status: UNREACHABLE - ${relayStatus.error || relayStatus.httpStatus}`);
    console.log(ts.running ? `Tailscale: RUNNING (${ts.self?.dnsName || ts.self?.ipv4}, HTTPS=${ts.httpsEnabled ? "ON" : "OFF"}, peers=${ts.sameUserOnlinePeersCount}/${ts.onlinePeersCount})` : `Tailscale: ${ts.installed ? `NOT RUNNING (${ts.backendState})` : "not installed"}`);
    console.log(`Pairing: ${base.creds ? `paired (${base.deviceId})` : "not paired"} | Port ${opts.port}: ${localPortOccupied ? `occupied (${localHttpStatus})` : "free"} | Policy: ${policy.readonly ? "READONLY" : "FULL"} | DLP: ${policy.dlp ? "ON" : "OFF"}`);
  }
  if (!healthy) process.exitCode = 1;
}

function runReport() {
  const p = resolveProxyForUrl(opts.relay), { creds: _, deviceId: __, ...base } = baseDiagSnapshot();
  let recentGatewayLogTail = [];
  try { recentGatewayLogTail = fs.readFileSync(gatewayLogPath, "utf8").split(/\r?\n/).slice(-20).filter(Boolean).map((l) => sanitizeText(l, 240)); } catch {}
  console.log(JSON.stringify({
    generatedAt: new Date().toISOString(), ...base, port: opts.port,
    proxy: { mode: p.mode, source: p.source, description: p.description || "", reason: p.reason || "" },
    policy: { ...base.policy, allowToolsCount: policy.allowTools.size, denyToolsCount: policy.denyTools.size },
    recentGatewayLogTail
  }, null, 2));
}

async function runBench() {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "pcc-bench-"));
  const files = [];
  for (let i = 0; i < 24; i++) {
    const f = path.join(tmpDir, `sample-${i}.txt`);
    await fsp.writeFile(f, `line1 file ${i}\nneedle_token_${i % 4} benchmark payload\nline3 end\n`, "utf8");
    files.push(f);
  }
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", async () => {
      const rpc = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      const content = await fsp.readFile(rpc.params.arguments.path, "utf8");
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: content }] } }));
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const baselineUrl = `http://127.0.0.1:${srv.address().port}/mcp`;
  const bp = createPolicy({ readonly: true, dlp: true });
  const benchIndex = createWorkspaceIndex({ rootDir: tmpDir, policy: bp, watch: false });
  const benchEngine = createTurboEngine({ policy: bp, workspaceIndex: benchIndex });
  const turboBridge = createLocalBridge({ localBaseUrl: baselineUrl, localGatewayToken: "", policy: bp, isGatewayHealthy: () => true, turboEngine: benchEngine, log: () => {} });
  const legacyBridge = createLocalBridge({ localBaseUrl: baselineUrl, localGatewayToken: "", policy: bp, isGatewayHealthy: () => true, turboEngine: null, log: () => {} });
  const callRead = (br, id, p) => br.forwardRequest({ body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "read_file", arguments: { path: p } } }) });

  try {
    await callRead(legacyBridge, 0, files[0]);
    await callRead(turboBridge, 0, files[0]);
    await benchIndex.ensureReady();
    const t0 = performance.now();
    for (let i = 0; i < 24; i++) await callRead(legacyBridge, i + 1, files[i]);
    const legacySeqMs = performance.now() - t0;

    const t1 = performance.now();
    await turboBridge.forwardRequest({ body: JSON.stringify({ jsonrpc: "2.0", id: 100, method: "tools/call", params: { name: "turbo_read_files", arguments: { paths: files } } }) });
    const turboMultiReadMs = performance.now() - t1;

    const t2 = performance.now();
    for (let i = 0; i < 50; i++) await callRead(legacyBridge, 200 + i, files[i % 24]);
    const legacySingleAvgMs = (performance.now() - t2) / 50;

    const t3 = performance.now();
    for (let i = 0; i < 50; i++) await callRead(turboBridge, 300 + i, files[i % 24]);
    const turboSingleAvgMs = (performance.now() - t3) / 50;

    const t4 = performance.now();
    const searchOut = await turboBridge.forwardRequest({ body: JSON.stringify({ jsonrpc: "2.0", id: 400, method: "tools/call", params: { name: "turbo_search", arguments: { path: tmpDir, query: "needle_token_0" } } }) });
    const turboSearchMs = performance.now() - t4;

    const t5 = performance.now();
    const locOut = await turboBridge.forwardRequest({ body: JSON.stringify({ jsonrpc: "2.0", id: 450, method: "tools/call", params: { name: "turbo_locate", arguments: { query: "sample-12" } } }) });
    const turboLocateMs = performance.now() - t5;

    const t6 = performance.now();
    await turboBridge.forwardRequest({ body: JSON.stringify({ jsonrpc: "2.0", id: 500, method: "tools/call", params: { name: "turbo_sysinfo", arguments: { include_disk: false } } }) });
    const turboSysinfoMs = performance.now() - t6;

    const kpA = await generateE2eeKeyPair();
    const t7 = performance.now();
    const enc = await encryptEnvelope('{"jsonrpc":"2.0","id":1,"method":"ping"}', kpA.publicKey, { aad: "req" });
    await decryptEnvelope(enc, kpA.privateKeyPkcs8, { aad: "req" });
    const e2eeRoundTripMs = performance.now() - t7;

    const locData = JSON.parse(locOut.body)?.result?.structuredContent || {};
    const summary = {
      ok: true, version: PKG_VERSION, ripgrep: hasRipgrep(), nativeRust: Boolean(findNativeBinary()),
      benchmarks: {
        singleReadLegacyHttpMs: Number(legacySingleAvgMs.toFixed(3)),
        singleReadTurboMs: Number(turboSingleAvgMs.toFixed(3)),
        singleReadSpeedup: Number((legacySingleAvgMs / Math.max(0.01, turboSingleAvgMs)).toFixed(1)),
        multiFile24LegacySequentialMs: Number(legacySeqMs.toFixed(2)),
        multiFile24TurboParallelMs: Number(turboMultiReadMs.toFixed(2)),
        multiFile24Speedup: Number((legacySeqMs / Math.max(0.01, turboMultiReadMs)).toFixed(1)),
        turboSearchMs: Number(turboSearchMs.toFixed(2)),
        turboSearchEngine: JSON.parse(searchOut.body)?.result?.structuredContent?.engine || "unknown",
        turboLocateMs: Number(turboLocateMs.toFixed(3)),
        turboLocateEngine: locData.engine || "unknown",
        turboSysinfoMs: Number(turboSysinfoMs.toFixed(2)),
        e2eeRoundTripMs: Number(e2eeRoundTripMs.toFixed(2))
      }
    };
    if (opts.json) console.log(JSON.stringify(summary, null, 2));
    else {
      const b = summary.benchmarks;
      console.log(`Private Desktop MCP Turbo Benchmark (v${PKG_VERSION})\n${"─".repeat(62)}`);
      console.log(`Single read_file:   ${b.singleReadTurboMs}ms (turbo) vs ${b.singleReadLegacyHttpMs}ms (HTTP hop)  → ${b.singleReadSpeedup}x faster`);
      console.log(`24-file batch read: ${b.multiFile24TurboParallelMs}ms (turbo) vs ${b.multiFile24LegacySequentialMs}ms (24x HTTP) → ${b.multiFile24Speedup}x faster`);
      console.log(`turbo_locate (${b.turboLocateEngine}): ${b.turboLocateMs}ms | turbo_search (${b.turboSearchEngine}): ${b.turboSearchMs}ms`);
      console.log(`turbo_sysinfo: ${b.turboSysinfoMs}ms | E2EE X25519+AES-256-GCM round-trip: ${b.e2eeRoundTripMs}ms`);
    }
  } finally {
    benchIndex.close();
    benchEngine.shutdown();
    await new Promise((r) => srv.close(() => r()));
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
}

function resolveSetupEndpoint() {
  if (opts.relayExplicit) return { url: opts.relay, mode: "custom-relay" };
  if (opts.setupHub && !opts.exposeTailscale && !opts.setupTailscale) return { url: `http://127.0.0.1:${opts.hubPort}`, mode: "local-hub" };
  if (opts.setupHub || opts.setupTailscale) {
    const ts = getTailscaleStatus();
    if (!ts.running) throw new Error(`Tailscale is not running (${ts.backendState}). Run \`tailscale up\` or pass --relay <url>.`);
    const urls = buildTailscaleNodeUrls(ts, { httpsPort: opts.tsHttpsPort, directPort: opts.tsDirectPort });
    const base = opts.tsDirect ? urls.directBase : urls.preferredBase;
    if (!base) throw new Error("Unable to determine Tailscale URL.");
    return { url: base, mode: opts.setupHub ? "tailscale-hub" : "tailscale-node" };
  }
  return { url: opts.relay, mode: "cloudflare" };
}

function runSetupClient() {
  const target = String(opts.targetClient || "").toLowerCase().trim();
  if (!target) {
    const msg = `Specify a target client: ${SUPPORTED_CLIENTS.join(", ")} or "all"`;
    if (opts.json) console.log(JSON.stringify({ ok: false, error: msg, supportedClients: SUPPORTED_CLIENTS }, null, 2));
    else console.error(msg);
    process.exitCode = 2;
    return;
  }
  let endpoint;
  try { endpoint = resolveSetupEndpoint(); }
  catch (e) {
    if (opts.json) console.log(JSON.stringify({ ok: false, error: e.message }, null, 2));
    else console.error("❌ " + e.message);
    process.exitCode = 1;
    return;
  }
  const clients = target === "all" ? SUPPORTED_CLIENTS : [target];
  const results = clients.map((client) => {
    try {
      return { ...configureMcpClient({ client, relayUrl: endpoint.url, serverName: opts.serverName || undefined, bearerToken: opts.sharedToken || "", configPath: clients.length === 1 && opts.clientConfigPath ? opts.clientConfigPath : undefined, dryRun: opts.dryRun }), endpointMode: endpoint.mode };
    } catch (e) { process.exitCode = 1; return { ok: false, client, error: e.message }; }
  });
  if (opts.json) { console.log(JSON.stringify(clients.length === 1 ? results[0] : { ok: results.every((r) => r.ok), results }, null, 2)); return; }
  for (const r of results) {
    if (!r.ok) console.error(`❌ [${r.client}] ${r.error}`);
    else {
      console.log(`${r.dryRun ? "🔍 [DRY-RUN]" : "✅"} [${r.client}] ${r.action.toUpperCase()} (${r.endpointMode}) → ${r.path}`);
      if (r.dryRun) console.log(r.preview.trimEnd());
    }
  }
}

const makeLocalDevice = () => ({
  id: "local:" + os.hostname().toLowerCase(), name: opts.deviceName, hostName: os.hostname(),
  platform: process.platform, arch: process.arch, mode: policy.readonly ? "READONLY" : "FULL",
  isGatewayHealthy: () => gatewayHealthy || Boolean(turboEngine), localBridge
});

async function startTailscaleTransport({ optional = false } = {}) {
  const tsStatus = getTailscaleStatus();
  if (!tsStatus?.running) {
    if (optional) { logLine("info", `ℹ️ Tailscale not active (${tsStatus?.backendState || "NotInstalled"}); continuing with Cloudflare relay only.`); return null; }
    throw new Error(`Tailscale is not running (state=${tsStatus?.backendState || "unknown"}${tsStatus?.error ? ": " + tsStatus.error : ""}). Run \`tailscale up\` first.`);
  }
  if (optional) {
    const lock = acquireTailscaleLock();
    if (!lock.acquired) {
      logLine("info", `ℹ️ Another PCC instance (pid=${lock.owner.pid}, session=#${lock.owner.sessionId || "default"}) already owns Tailscale Serve; running session #${opts.sessionId} over Cloudflare relay only.`);
      return null;
    }
  }
  let handle;
  try {
    handle = await startTailscaleNodeServer({
      tsStatus, localBridge, deviceName: opts.deviceName, cliVersion: PKG_VERSION,
      policyMode: policy.readonly ? "READONLY" : "FULL", machineContext: collectEnrichedContext(),
      e2eePublicKey: e2eeKeyPair?.publicKey || "",
      isGatewayHealthy: () => gatewayHealthy || Boolean(turboEngine), preferDirect: opts.tsDirect,
      httpsPort: opts.tsHttpsPort, directPort: opts.tsDirectPort, allowedUsers: opts.allowTsUsers,
      allowedTags: opts.allowTsTags, sharedToken: opts.sharedToken,
      fileTransferRegistry: turboEngine?.getFileTransferRegistry?.() || null
    });
    turboEngine?.setPublicBaseUrl?.(handle.endpointBase);
  } catch (err) {
    releaseTailscaleLock();
    if (optional) {
      logLine("warn", `⚠️ Tailscale Serve unavailable (${sanitizeText(err?.message || err, 120)}); continuing with Cloudflare relay only.`);
      return null;
    }
    throw err;
  }
  tailscaleNodeHandle = handle;
  logLine("info", `🔒 Tailscale node ready (${handle.mode}): ${handle.endpointUrl}`);
  if (opts.json) console.log(JSON.stringify({ event: "tailscale_node_ready", mode: handle.mode, deviceName: handle.name, nodeId: handle.nodeId, endpointUrl: handle.endpointUrl, turbo: Boolean(turboEngine), policy: policy.readonly ? "READONLY" : "FULL" }));
  return handle;
}

async function startMeshHub({ exposeTailscale = false, includeLocal = false } = {}) {
  const handle = await startTailnetMeshHubServer({
    port: opts.hubPort, exposeTailscale, preferDirect: opts.tsDirect, tsHttpsPort: opts.tsHttpsPort,
    tsDirectPort: opts.tsDirectPort, allowedUsers: opts.allowTsUsers, allowedTags: opts.allowTsTags,
    sharedToken: opts.sharedToken,
    hubOptions: { ...hubBaseOptions(), localDevice: includeLocal ? makeLocalDevice() : null }
  });
  tailnetHubHandle = handle;
  const devices = handle.hub.getDevicesList();
  const onlineDevices = devices.filter((d) => d.online).length;
  logLine("info", `🕸️  Tailnet Mesh Hub ready (${handle.mode}): ${handle.endpointUrl} (${onlineDevices}/${devices.length} online)`);
  if (opts.json) {
    console.log(JSON.stringify({
      event: "tailnet_hub_ready", mode: handle.mode, endpointUrl: handle.endpointUrl, adminUrl: handle.adminUrl, onlineDevices,
      devices: devices.map((d) => ({ id: d.id, name: d.name, transport: d.transport, online: d.online, platform: d.platform, readOnly: d.readOnly }))
    }));
  }
  return handle;
}

async function runNodeDaemon({ mode, autoTailscale = false }) {
  const isCloud = mode === "cloud" || mode === "hybrid";
  const isTs = mode === "tailscale" || mode === "hybrid";
  const title = opts.command === "up" ? "UNIFIED UP" : mode === "tailscale" ? "TAILSCALE NODE" : mode === "hybrid" ? "HYBRID" : "REMOTE";
  logLine("info", `╔══════════════ PCC ${title} v${PKG_VERSION} ══════════════╗`);
  logLine("info", `Transport: ${mode.toUpperCase()} | Engine: ${turboEngine ? `TURBO (${findNativeBinary() ? "rust-native" : hasRipgrep() ? "rg" : "node"})` : "GATEWAY"} | Policy: ${policy.readonly ? "READONLY" : "FULL"} | DLP: ${policy.dlp ? "ON" : "OFF"}${e2eeKeyPair ? ` | E2EE: ${opts.e2eeRequired ? "REQUIRED" : "ON"}` : ""}${opts.bridgeTailnet ? " | Tailnet Bridge: ON" : ""}`);
  if (trace) logLine("warn", "TRACE mode can display private user content in this terminal; do not share these logs.");
  logLine("info", "╚═══════════════════════════════════════════════════════════╝");

  if (workspaceIndex) {
    workspaceIndex.ensureReady().then((stats) => {
      if (debug) logLine("debug", `⚡ Workspace index ready: ${stats.fileCount} files, ${stats.symbolCount} symbols (${stats.engine}, ${stats.lastBuildMs}ms)`);
      if (socket?.readyState === WebSocket.OPEN) pushToolManifest(socket).catch(() => {});
    }).catch(() => {});
  }

  try {
    let credentials = null;
    if (isCloud) {
      const existing = saved();
      credentials = existing || (await pair());
      activeCreds = credentials;
      if (existing) logLine("info", "💾 Stored device pairing found");
    }
    await startGateway({ background: Boolean(turboEngine) });
    const tsNode = isTs ? await startTailscaleTransport({ optional: autoTailscale }) : null;
    const hubHandle = opts.withHub ? await startMeshHub({ exposeTailscale: false, includeLocal: true }) : null;

    if (!isCloud) {
      reportDevice(null, { tsNode, hubHandle });
      const msg = `SERVING OVER TAILSCALE at ${tsNode.endpointUrl} (Ctrl+C to stop).`;
      if (opts.json) console.error(msg); else console.log(msg);
      await stopPromise;
      return;
    }

    let retries = 0;
    while (!stopping) {
      const r = await connectWs(credentials, { tsNode, hubHandle, onHealthy: () => { retries = 0; } });
      if (r.unauthorized) { forget(); logLine("error", "Credentials revoked; run again to pair."); break; }
      if (stopping) break;
      const baseMs = Math.min(30000, 1500 * 2 ** Math.min(5, ++retries));
      const jitterMs = Math.round(baseMs * (0.75 + Math.random() * 0.5));
      logLine("warn", `Reconnecting in ${(jitterMs / 1000).toFixed(1)}s`);
      await Promise.race([sleep(jitterMs), stopPromise]);
    }
  } catch (e) {
    logLine("error", "ERROR: " + sanitizeText(e.message, 250));
    process.exitCode = 1;
  } finally {
    await tailnetHubHandle?.close().catch(() => {}); tailnetHubHandle = null;
    await tailscaleNodeHandle?.close().catch(() => {}); tailscaleNodeHandle = null;
    releaseTailscaleLock();
    await tailnetBridgeHub?.destroy?.().catch(() => {});
    stopGateway();
    cleanupEmptyAutoWorkspace();
  }
}

async function runHub() {
  logLine("info", `╔══════════════ PCC TAILNET MESH HUB v${PKG_VERSION} ══════════════╗`);
  logLine("info", `Mode: ${opts.exposeTailscale ? "TAILSCALE-EXPOSED HUB" : "LOCAL LOOPBACK MESH HUB"} | Auto-Discovery: ${opts.discoverTailscale ? "ON" : "OFF"}${opts.withLocal ? " | Local Engine: ON" : ""}`);
  logLine("info", "╚═══════════════════════════════════════════════════════════╝");
  try {
    if (opts.withLocal) await startGateway({ background: Boolean(turboEngine) });
    const handle = await startMeshHub({ exposeTailscale: opts.exposeTailscale, includeLocal: opts.withLocal });
    logLine("info", `📋 Admin Dashboard: ${handle.adminUrl}`);
    for (const d of handle.hub.getDevicesList()) logLine("info", `    • ${d.name} (${d.transport}, ${d.online ? "ONLINE" : "offline"}, ${d.platform})`);
    if (!opts.json) console.log(`\nTAILNET MESH HUB READY: ${handle.endpointUrl}\nConfigure AI client: private-desktop-mcp setup-client <client> --hub --dry-run\nCtrl+C to stop.\n`);
    await stopPromise;
  } catch (e) {
    logLine("error", "ERROR: " + sanitizeText(e.message, 250));
    process.exitCode = 1;
  } finally {
    await tailnetHubHandle?.close().catch(() => {}); tailnetHubHandle = null;
    stopGateway();
  }
}

function stop() {
  if (stopping) return;
  stopping = true;
  resolveStop?.();
  logLine("info", "Disconnecting PCC...");
  try { socket?.close(1000, "Manual disconnect"); } catch {}
  Promise.allSettled([tailscaleNodeHandle?.close(), tailnetHubHandle?.close(), tailnetBridgeHub?.destroy?.()]).finally(() => {
    releaseTailscaleLock();
    stopGateway();
    cleanupEmptyAutoWorkspace();
    setTimeout(() => process.exit(0), 200).unref();
  });
}

process.on("SIGINT", stop);
process.on("SIGTERM", stop);

async function runKeygen() {
  const kp = await loadOrCreateE2eeKeyPair();
  if (opts.json) {
    console.log(JSON.stringify({ ok: true, version: E2EE_VERSION, publicKey: kp.publicKey, keyPath: e2eeKeyPath, createdAt: kp.createdAt }, null, 2));
  } else {
    console.log(`E2EE X25519 Keypair Ready (${e2eeKeyPath}, mode 0600)\nPublic Key: ${kp.publicKey}\nStart desktop node with: pcc up --e2ee  (or --e2ee-required)`);
  }
}

async function runE2eeProxy() {
  if (!Number.isInteger(opts.e2eePort) || opts.e2eePort < 1024 || opts.e2eePort > 65535) {
    throw new Error("Invalid --e2ee-port: " + opts.e2eePort);
  }
  let cachedPubKey = isValidPublicKey(opts.e2eePubKey) ? opts.e2eePubKey : "";
  let pubKeyFetchedAt = cachedPubKey ? Date.now() : 0;

  async function resolveRecipientPubKey(force = false) {
    if (isValidPublicKey(opts.e2eePubKey)) return opts.e2eePubKey;
    if (!force && cachedPubKey && Date.now() - pubKeyFetchedAt < 60000) return cachedPubKey;
    const { dispatcher } = remoteTransport();
    const res = await fetch(opts.relay + "/mcp", {
      method: "POST",
      headers: relayAuthHeaders({ "content-type": "application/json", accept: "application/json" }),
      body: JSON.stringify({ jsonrpc: "2.0", id: "e2ee-discover", method: "tools/call", params: { name: "relay_list_devices", arguments: {} } }),
      signal: AbortSignal.timeout(12000),
      ...(dispatcher ? { dispatcher } : {})
    });
    const parsed = await res.json();
    const devices = parsed?.result?.structuredContent?.devices || [];
    const targetQ = String(opts.targetDevice || opts.defaultDevice || "").trim().toLowerCase();
    const match = devices.find((d) => {
      if (!d?.online || !isValidPublicKey(d.e2eePublicKey)) return false;
      if (!targetQ) return Boolean(d.selected) || devices.filter((x) => x.online && isValidPublicKey(x.e2eePublicKey)).length === 1;
      return String(d.id).toLowerCase() === targetQ || String(d.name || "").toLowerCase() === targetQ;
    });
    if (!match) throw new Error("No online E2EE-enabled device found on relay. Start desktop node with `--e2ee` or pass `--pub-key <pcc_pub_...>`.");
    cachedPubKey = match.e2eePublicKey;
    pubKeyFetchedAt = Date.now();
    return cachedPubKey;
  }

  const proxyServer = http.createServer(async (req, res) => {
    const host = String(req.headers.host || "").toLowerCase();
    if (host && !/^(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/.test(host)) { sendJson(res, 403, { error: "Forbidden host" }); return; }
    if (req.headers.origin) { sendJson(res, 403, { error: "Browser Origin rejected" }); return; }
    const pathname = new URL(req.url || "/", "http://127.0.0.1").pathname;
    if (pathname === "/healthz" && req.method === "GET") { sendJson(res, 200, { ok: true, mode: "e2ee-proxy", relay: opts.relay, version: PKG_VERSION }); return; }
    if (pathname !== "/mcp" || !["POST", "DELETE"].includes(req.method || "")) { sendJson(res, 405, { error: "POST /mcp only" }); return; }
    try {
      const plaintext = req.method === "DELETE" ? "" : await readIncomingBody(req, 8 * 1024 * 1024);
      const pubKey = await resolveRecipientPubKey();
      const ephemeral = await generateE2eeKeyPair();
      const encryptedBody = plaintext ? JSON.stringify(await encryptEnvelope(plaintext, pubKey, { aad: "req", replyPub: ephemeral.publicKey })) : "";
      const { dispatcher } = remoteTransport();
      const fwdHeaders = relayAuthHeaders({
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        [E2EE_HEADER]: E2EE_VERSION,
        ...(opts.targetDevice ? { "x-target-device": opts.targetDevice } : {})
      });
      for (const k of ["mcp-session-id", "mcp-protocol-version"]) { if (req.headers[k]) fwdHeaders[k] = String(req.headers[k]); }
      const upstream = await fetch(opts.relay + "/mcp", {
        method: req.method, headers: fwdHeaders, ...(encryptedBody ? { body: encryptedBody } : {}),
        signal: AbortSignal.timeout(75000), ...(dispatcher ? { dispatcher } : {})
      });
      const rawText = await upstream.text();
      const outHeaders = { "cache-control": "no-store" };
      for (const k of ["content-type", "mcp-session-id", "mcp-protocol-version"]) { if (upstream.headers.has(k)) outHeaders[k] = upstream.headers.get(k); }
      if (upstream.headers.get(E2EE_HEADER) === E2EE_VERSION && rawText) {
        const dec = await decryptEnvelope(JSON.parse(rawText), ephemeral.privateKeyPkcs8, { aad: "res" });
        res.writeHead(upstream.status, { ...outHeaders, "content-type": "application/json" });
        res.end(dec.plaintext);
      } else {
        res.writeHead(upstream.status, outHeaders);
        res.end(rawText);
      }
    } catch (err) {
      sendJson(res, 502, { error: "E2EE proxy error", message: sanitizeText(err?.message || String(err), 200) });
    }
  });

  await new Promise((resolve, reject) => {
    proxyServer.once("error", reject);
    proxyServer.listen(opts.e2eePort, "127.0.0.1", () => { proxyServer.off("error", reject); resolve(); });
  });
  const endpointUrl = `http://127.0.0.1:${opts.e2eePort}/mcp`;
  if (opts.json) console.log(JSON.stringify({ event: "e2ee_proxy_ready", endpointUrl, relay: opts.relay, pinnedPublicKey: Boolean(cachedPubKey) }));
  else logLine("info", `🔐 E2EE Blind-Relay Proxy ready: ${endpointUrl} → ${opts.relay}/mcp (zero-knowledge X25519+AES-256-GCM)`);
  await stopPromise;
  await new Promise((r) => proxyServer.close(() => r()));
}

async function runBuildNative() {
  const manifestPath = path.join(root, "native", "pcc-native", "Cargo.toml");
  if (!fs.existsSync(manifestPath)) {
    const msg = `Rust crate manifest not found at ${manifestPath}`;
    if (opts.json) console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
    else console.error("❌ " + msg);
    process.exitCode = 1;
    return;
  }
  if (!hasCargo()) {
    const msg = "Rust toolchain (`cargo`) not found in PATH. Install from https://rustup.rs and re-run `pcc build-native`.";
    if (opts.json) console.log(JSON.stringify({ ok: false, error: msg }, null, 2));
    else console.error("❌ " + msg);
    process.exitCode = 1;
    return;
  }
  const t0 = Date.now();
  const tmpTargetDir = await fsp.mkdtemp(path.join(os.tmpdir(), "pcc-native-build-"));
  const exe = process.platform === "win32" ? "pcc-native.exe" : "pcc-native";
  const destPath = defaultNativeInstallPath();
  try {
    if (!opts.json) logLine("info", "🦀 Compiling zero-dependency Rust accelerator (pcc-native)...");
    const res = spawnSync("cargo", ["build", "--release", "--manifest-path", manifestPath, "--target-dir", tmpTargetDir], {
      encoding: "utf8",
      timeout: 180000,
      windowsHide: true
    });
    if (res.error || res.status !== 0) {
      throw new Error(sanitizeText((res.stderr || res.error?.message || "cargo build failed").trim(), 400));
    }
    const builtBin = path.join(tmpTargetDir, "release", exe);
    await fsp.mkdir(path.dirname(destPath), { recursive: true, mode: 0o700 });
    const tmpDest = `${destPath}.tmp-${process.pid}`;
    await fsp.copyFile(builtBin, tmpDest);
    if (process.platform !== "win32") await fsp.chmod(tmpDest, 0o755);
    await fsp.rename(tmpDest, destPath);
    resetNativeBinaryCache();
    const ver = spawnSync(destPath, ["version"], { encoding: "utf8", timeout: 2000, windowsHide: true });
    const elapsedMs = Date.now() - t0;
    const out = { ok: true, binaryPath: destPath, version: String(ver.stdout || "").trim(), elapsedMs };
    if (opts.json) console.log(JSON.stringify(out, null, 2));
    else console.log(`✅ Built and installed native Rust accelerator in ${formatElapsed(elapsedMs)} → ${destPath}\n   All future \`pcc\` and \`npx\` sessions will automatically use rust-native (<1ms indexing).`);
  } catch (err) {
    if (opts.json) console.log(JSON.stringify({ ok: false, error: err?.message || String(err) }, null, 2));
    else console.error("❌ Native build failed: " + (err?.message || err));
    process.exitCode = 1;
  } finally {
    await fsp.rm(tmpTargetDir, { recursive: true, force: true }).catch(() => {});
  }
}

const HELP_TEXT = `Private Desktop MCP v${PKG_VERSION} (bin: pcc | private-desktop-mcp)
Fastest start: run \`pcc\` (or \`npx @juexibobi/private-desktop-mcp\`) inside any folder!
Subcommands:
  up (default)                 ALL-IN-ONE daemon: Native Turbo Engine (<30ms) + Cloudflare Cloud (Gemini Web) + auto-Tailscale P2P
  connect                      Pair & connect to Cloudflare relay (or --tailscale / --hybrid)
  serve                        Serve this desktop over Tailscale P2P (add --cloud for hybrid)
  hub                          Multi-device Tailnet Mesh Hub (auto-discovers Tailscale nodes)
  build-native [--json]        Compile & install the zero-dependency Rust accelerator into ~/.config/PrivateDesktopMCP/bin/
  keygen [--json]              Generate or inspect local X25519 E2EE keypair (zero-knowledge blind relay)
  e2ee-proxy                   Local loopback E2EE proxy (127.0.0.1:8722/mcp) encrypting all traffic to Cloudflare relay
  bench [--json]               Live benchmark comparing Turbo Engine vs legacy HTTP hop
  status | doctor | report     Preflight checks & sanitized diagnostics (add --json)
  setup-client <client|all>    Configure MCP client (${SUPPORTED_CLIENTS.join(", ")})
  reset [--json]               Clear local device pairing credentials
Key Options:
  --cloud | --cloud-only | --tailscale-only | --hybrid | --tailscale | --transport <mode>
  --e2ee | --e2ee-required | --e2ee-port <n> | --pub-key <pcc_pub_...> | --device <name>
  --index-dir <dir> (repeatable; or ~/.config/PrivateDesktopMCP/index.json)
  --bridge-tailnet | --with-hub | --with-dc | --no-turbo | --fast-only | --with-local | --expose-tailscale
  --relay <url> | --port <n> | --hub-port <n> | --ts-https-port <n> | --ts-port <n> | --ts-direct
  --peer <[name=]url> | --peer-tag <tag> | --allow-ts-user <login> | --allow-ts-tag <tag>
  --token <secret> | --relay-token <secret> | --peer-token <secret> | --default-device <name> | --no-discover
  --name <name> | --readonly | --allow-dir <dir> | --allow-tools <csv> | --deny-tools <csv> | --servers <file> | --no-dlp
  --no-open | --dry-run | --config <path> | --json | --safe | --debug | --trace
Default relay: ${DEFAULT_RELAY} | Approval: ${opts.relay}/admin/devices`;

async function runWorkspaces() {
  const action = String(opts.subarg || "list").toLowerCase();
  const maxAgeDays = 7;
  const now = Date.now();
  let items = [];
  if (fs.existsSync(autoWorkspacesRoot)) {
    for (const d of fs.readdirSync(autoWorkspacesRoot, { withFileTypes: true })) {
      if (!d.isDirectory() || !d.name.startsWith("ws-")) continue;
      const full = path.join(autoWorkspacesRoot, d.name);
      try {
        const st = fs.statSync(full);
        const files = fs.readdirSync(full);
        const ageDays = Math.round(((now - st.mtimeMs) / 86400000) * 10) / 10;
        items.push({ name: d.name, path: full, fileCount: files.length, empty: files.length === 0, ageDays });
      } catch {}
    }
  }
  if (action === "clean" || action === "prune") {
    const removed = [];
    for (const item of items) {
      if (item.empty || item.ageDays >= maxAgeDays) {
        if (!opts.dryRun) {
          try { fs.rmSync(item.path, { recursive: true, force: true }); } catch {}
        }
        removed.push(item);
      }
    }
    const payload = { ok: true, action: "clean", dryRun: opts.dryRun, root: autoWorkspacesRoot, removedCount: removed.length, keptCount: items.length - removed.length, removed };
    if (opts.json) console.log(JSON.stringify(payload, null, 2));
    else console.log(`${opts.dryRun ? "[dry-run] Would remove" : "Removed"} ${removed.length} workspace(s), kept ${payload.keptCount} in ${autoWorkspacesRoot}`);
    return;
  }
  const payload = { ok: true, action: "list", root: autoWorkspacesRoot, count: items.length, workspaces: items };
  if (opts.json) console.log(JSON.stringify(payload, null, 2));
  else if (items.length === 0) console.log(`No auto workspaces found in ${autoWorkspacesRoot}`);
  else console.log(`Auto workspaces (${items.length}) in ${autoWorkspacesRoot}:\n` + items.map((i) => `  - ${i.name} (${i.fileCount} item(s), ${i.ageDays}d old)`).join("\n"));
}

async function runService() {
  const action = String(opts.subarg || "status").toLowerCase();
  const sessionTag = process.argv.some((a) => a === "--session" || a.startsWith("--session=") || a === "--tag" || a.startsWith("--tag=")) ? opts.sessionId : "main";
  const cliEntry = path.join(root, "bin", "cli.mjs");
  const argsList = [cliEntry, "up", "--session", sessionTag, ...(opts.workspaceDir ? ["--workspace", opts.workspaceDir] : ["--keep-cwd"])];

  if (process.platform === "linux") {
    const unitDir = path.join(os.homedir(), ".config", "systemd", "user");
    const unitPath = path.join(unitDir, "pcc.service");
    const unitBody = [
      "[Unit]",
      "Description=Private Desktop MCP (PCC) Persistent Node",
      "After=network-online.target",
      "",
      "[Service]",
      "Type=simple",
      `ExecStart=${process.execPath} ${argsList.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(" ")}`,
      "Restart=on-failure",
      "RestartSec=5",
      `Environment=PATH=${process.env.PATH || "/usr/local/bin:/usr/bin:/bin"}`,
      "",
      "[Install]",
      "WantedBy=default.target",
      ""
    ].join("\n");

    if (action === "install") {
      if (!opts.dryRun) {
        fs.mkdirSync(unitDir, { recursive: true });
        writeFileAtomic(unitPath, unitBody);
        spawnSync("systemctl", ["--user", "daemon-reload"], { encoding: "utf8", timeout: 5000 });
        spawnSync("systemctl", ["--user", "enable", "--now", "pcc.service"], { encoding: "utf8", timeout: 10000 });
      }
      const payload = { ok: true, platform: "linux", manager: "systemd-user", action: "install", dryRun: opts.dryRun, unitPath, sessionId: sessionTag, unitBody };
      if (opts.json) console.log(JSON.stringify(payload, null, 2));
      else console.log(`${opts.dryRun ? "[dry-run] Would install" : "Installed & started"} systemd user service at ${unitPath} (session #${sessionTag})`);
      return;
    }
    if (action === "uninstall" || action === "remove") {
      if (!opts.dryRun) {
        spawnSync("systemctl", ["--user", "disable", "--now", "pcc.service"], { encoding: "utf8", timeout: 10000 });
        try { fs.rmSync(unitPath, { force: true }); } catch {}
        spawnSync("systemctl", ["--user", "daemon-reload"], { encoding: "utf8", timeout: 5000 });
      }
      const payload = { ok: true, platform: "linux", manager: "systemd-user", action: "uninstall", dryRun: opts.dryRun, unitPath };
      if (opts.json) console.log(JSON.stringify(payload, null, 2));
      else console.log(`${opts.dryRun ? "[dry-run] Would remove" : "Stopped & removed"} ${unitPath}`);
      return;
    }
    const installed = fs.existsSync(unitPath);
    const active = installed ? spawnSync("systemctl", ["--user", "is-active", "pcc.service"], { encoding: "utf8", timeout: 3000 }).stdout.trim() : "not-installed";
    const payload = { ok: true, platform: "linux", manager: "systemd-user", action: "status", installed, active: active || "inactive", unitPath };
    if (opts.json) console.log(JSON.stringify(payload, null, 2));
    else console.log(`systemd --user service: ${payload.active} (${unitPath})`);
    return;
  }

  if (process.platform === "darwin") {
    const plistDir = path.join(os.homedir(), "Library", "LaunchAgents");
    const plistPath = path.join(plistDir, "com.privatedesktopmcp.pcc.plist");
    const plistBody = `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>\n  <key>Label</key><string>com.privatedesktopmcp.pcc</string>\n  <key>ProgramArguments</key><array>${[process.execPath, ...argsList].map((a) => `<string>${a}</string>`).join("")}</array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n</dict></plist>\n`;
    if (action === "install") {
      if (!opts.dryRun) {
        fs.mkdirSync(plistDir, { recursive: true });
        writeFileAtomic(plistPath, plistBody);
        spawnSync("launchctl", ["load", "-w", plistPath], { encoding: "utf8", timeout: 8000 });
      }
      const payload = { ok: true, platform: "darwin", manager: "launchd", action: "install", dryRun: opts.dryRun, plistPath, sessionId: sessionTag };
      if (opts.json) console.log(JSON.stringify(payload, null, 2));
      else console.log(`${opts.dryRun ? "[dry-run] Would install" : "Installed & loaded"} launchd agent at ${plistPath} (session #${sessionTag})`);
      return;
    }
    if (action === "uninstall" || action === "remove") {
      if (!opts.dryRun) {
        spawnSync("launchctl", ["unload", "-w", plistPath], { encoding: "utf8", timeout: 8000 });
        try { fs.rmSync(plistPath, { force: true }); } catch {}
      }
      const payload = { ok: true, platform: "darwin", manager: "launchd", action: "uninstall", dryRun: opts.dryRun, plistPath };
      if (opts.json) console.log(JSON.stringify(payload, null, 2));
      else console.log(`${opts.dryRun ? "[dry-run] Would remove" : "Unloaded & removed"} ${plistPath}`);
      return;
    }
    const installed = fs.existsSync(plistPath);
    const payload = { ok: true, platform: "darwin", manager: "launchd", action: "status", installed, plistPath };
    if (opts.json) console.log(JSON.stringify(payload, null, 2));
    else console.log(`launchd agent: ${installed ? "installed" : "not-installed"} (${plistPath})`);
    return;
  }

  const payload = { ok: false, platform: process.platform, error: "Automatic service install is currently supported on Linux (systemd --user) and macOS (launchd)." };
  if (opts.json) console.log(JSON.stringify(payload, null, 2));
  else console.log(payload.error);
}

if (opts.command === "help") {
  console.log(HELP_TEXT);
} else if (opts.command === "workspaces") {
  await runWorkspaces();
} else if (opts.command === "service") {
  await runService();
} else if (opts.command === "build-native") {
  await runBuildNative();
} else if (opts.command === "keygen") {
  await runKeygen();
} else if (opts.command === "e2ee-proxy") {
  await runE2eeProxy();
} else if (opts.command === "bench") {
  await runBench();
} else if (opts.command === "status") {
  const { creds, runtime: _, ...base } = baseDiagSnapshot();
  let localHttpStatus = null;
  try { localHttpStatus = (await fetch(localBaseUrl, { signal: AbortSignal.timeout(2000) })).status; } catch {}
  if (opts.json) {
    console.log(JSON.stringify({ ok: true, ...base, localPort: opts.port, localGatewayRunning: localHttpStatus !== null, localHttpStatus, policy: { readonly: policy.readonly, dlp: policy.dlp } }, null, 2));
  } else {
    console.log(`Paired: ${!!creds} | Relay: ${opts.relay} | Turbo: ${opts.turboEnabled ? (hasRipgrep() ? "ripgrep" : "native") : "disabled"}`);
    console.log(`Tailscale: ${base.tailscale.running ? `running (${base.tailscale.suggestedNodeUrl || base.tailscale.self?.ipv4})` : base.tailscale.backendState} | Local HTTP: ${localHttpStatus ?? "offline"}`);
  }
} else if (opts.command === "doctor") {
  await runDoctor();
} else if (opts.command === "report") {
  runReport();
} else if (opts.command === "setup-client") {
  runSetupClient();
} else if (opts.command === "reset") {
  forget();
  console.log(opts.json ? JSON.stringify({ ok: true, cleared: true, configPath }, null, 2) : "Local credentials cleared. Revoke old credentials in the admin page too.");
} else if (opts.command === "up") {
  await runNodeDaemon({ mode: opts.transport === "tailscale" ? "tailscale" : opts.transport === "cloudflare" ? "cloud" : "hybrid", autoTailscale: true });
} else if (opts.command === "serve") {
  await runNodeDaemon({ mode: opts.transport === "hybrid" ? "hybrid" : "tailscale", autoTailscale: false });
} else if (opts.command === "hub") {
  await runHub();
} else if (opts.command === "connect") {
  if (!["cloudflare", "tailscale", "hybrid"].includes(opts.transport)) {
    console.error(`Invalid --transport "${opts.transport}". Expected cloudflare, tailscale, or hybrid.`);
    process.exitCode = 2;
  } else {
    await runNodeDaemon({ mode: opts.transport === "cloudflare" ? "cloud" : opts.transport, autoTailscale: false });
  }
} else {
  console.error("Unknown command. Use help");
  process.exitCode = 2;
}
