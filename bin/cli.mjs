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
import { resolveProxyForUrl } from "./proxy.mjs";
import { relayAcceptsSharedToken } from "./relay-auth.mjs";
import { logLine, sanitizeText, setStdoutMode } from "./logging.mjs";
import { shortCallId, formatElapsed, loggingOptions } from "./activity.mjs";
import { createPolicy } from "./policy.mjs";
import { createTurboEngine, collectMachineContext, hasRipgrep } from "./turbo-engine.mjs";
import { createLocalBridge } from "./local-bridge.mjs";
import { SUPPORTED_CLIENTS, configureMcpClient } from "./client-setup.mjs";
import {
  DEFAULT_TAILSCALE_HTTPS_PORT,
  DEFAULT_TAILSCALE_DIRECT_PORT,
  getTailscaleStatus,
  buildTailscaleNodeUrls
} from "./tailscale.mjs";
import { startTailscaleNodeServer } from "./tailscale-node.mjs";
import { DEFAULT_HUB_PORT, TailnetMeshHub, startTailnetMeshHubServer } from "./tailscale-hub.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PKG_VERSION = (() => {
  try {
    return JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")).version || "0.8.0";
  } catch {
    return "0.8.0";
  }
})();

const DEFAULT_RELAY = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
const HEARTBEAT_INTERVAL_MS = 25000;
const MAX_GATEWAY_LOG_BYTES = 5 * 1024 * 1024;

function parseCsvList(raw) {
  return String(raw || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseArgs(argv) {
  let command = "";
  let subarg = "";
  let relay = process.env.PCC_RELAY_URL || DEFAULT_RELAY;
  let relayExplicit = Boolean(process.env.PCC_RELAY_URL);
  let transport = String(process.env.PCC_TRANSPORT || "").trim().toLowerCase();
  let port = Number(process.env.MCP_PORT || 8717);
  let hubPort = Number(process.env.PCC_HUB_PORT || DEFAULT_HUB_PORT);
  let tsHttpsPort = Number(process.env.PCC_TS_HTTPS_PORT || DEFAULT_TAILSCALE_HTTPS_PORT);
  let tsDirectPort = Number(process.env.PCC_TS_PORT || DEFAULT_TAILSCALE_DIRECT_PORT);
  let tsDirect = /^(1|true|yes)$/i.test(String(process.env.PCC_TS_DIRECT || ""));
  let exposeTailscale = false;
  let setupTailscale = false;
  let setupHub = false;
  let withLocal = false;
  let withHub = false;
  let withCloud = false;
  let cloudOnly = false;
  let tailscaleOnly = false;
  let bridgeTailnet = /^(1|true|yes)$/i.test(String(process.env.PCC_BRIDGE_TAILNET || ""));
  let turboEnabled = !/^(0|false|no)$/i.test(String(process.env.PCC_TURBO || "true"));
  let withDesktopCommander = /^(1|true|yes)$/i.test(String(process.env.PCC_WITH_DC || ""));
  let fastOnly = /^(1|true|yes)$/i.test(String(process.env.PCC_FAST_ONLY || ""));
  let includeSelf = false;
  let discoverTailscale = true;
  let allowAllTailnetPeers = false;
  let defaultDevice = process.env.PCC_DEFAULT_DEVICE || "";
  let sharedToken = process.env.PCC_TAILSCALE_TOKEN || "";
  let relayToken = process.env.PCC_RELAY_TOKEN || "";
  let peerToken = process.env.PCC_PEER_TOKEN || "";
  let serverName = "";
  let deviceName = os.hostname();
  let readonly = /^(1|true|yes)$/i.test(String(process.env.PCC_READONLY || ""));
  let dlp = !/^(0|false|no)$/i.test(String(process.env.PCC_DLP || "true"));
  let autoOpen = true;
  let jsonOutput = false;
  let dryRun = false;
  let targetClient = "";
  let clientConfigPath = "";
  let serversConfig = process.env.PCC_MCP_CONFIG || "";
  const allowDirs = String(process.env.PCC_ALLOW_DIRS || "")
    .split(path.delimiter)
    .map((s) => s.trim())
    .filter(Boolean);
  const allowTools = parseCsvList(process.env.PCC_ALLOW_TOOLS);
  const denyTools = parseCsvList(process.env.PCC_DENY_TOOLS);
  const allowTsUsers = parseCsvList(process.env.PCC_ALLOW_TS_USERS);
  const allowTsTags = parseCsvList(process.env.PCC_ALLOW_TS_TAGS);
  const peerTags = parseCsvList(process.env.PCC_PEER_TAGS);
  const staticPeers = parseCsvList(process.env.PCC_PEERS);

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith("-")) {
      if (!command) command = arg;
      else if (!subarg) subarg = arg;
      continue;
    }
    const eq = arg.indexOf("=");
    const flag = eq > 0 ? arg.slice(0, eq) : arg;
    const inlineVal = eq > 0 ? arg.slice(eq + 1) : null;
    const nextVal = () => (inlineVal !== null ? inlineVal : argv[++i] || "");

    if (flag === "--help" || flag === "-h") command = "help";
    else if (flag === "--relay") {
      relay = nextVal().replace(/\/+$/, "");
      relayExplicit = true;
    } else if (flag === "--transport") transport = nextVal().trim().toLowerCase();
    else if (flag === "--tailscale") {
      if (!transport) transport = "tailscale";
      setupTailscale = true;
    } else if (flag === "--hybrid") {
      transport = "hybrid";
    } else if (flag === "--cloud") {
      withCloud = true;
    } else if (flag === "--cloud-only") {
      cloudOnly = true;
    } else if (flag === "--tailscale-only" || flag === "--local-only") {
      tailscaleOnly = true;
    } else if (flag === "--bridge-tailnet") {
      bridgeTailnet = true;
    } else if (flag === "--with-hub") {
      withHub = true;
    } else if (flag === "--no-turbo") {
      turboEnabled = false;
      withDesktopCommander = true;
    } else if (flag === "--with-dc") {
      withDesktopCommander = true;
    } else if (flag === "--fast-only") {
      fastOnly = true;
      withDesktopCommander = false;
    } else if (flag === "--hub") {
      setupHub = true;
    } else if (flag === "--port") port = Number(nextVal());
    else if (flag === "--hub-port") hubPort = Number(nextVal());
    else if (flag === "--ts-https-port") tsHttpsPort = Number(nextVal());
    else if (flag === "--ts-port") tsDirectPort = Number(nextVal());
    else if (flag === "--ts-direct") tsDirect = true;
    else if (flag === "--expose-tailscale") exposeTailscale = true;
    else if (flag === "--with-local") withLocal = true;
    else if (flag === "--include-self") includeSelf = true;
    else if (flag === "--no-discover") discoverTailscale = false;
    else if (flag === "--allow-all-tailnet-peers") allowAllTailnetPeers = true;
    else if (flag === "--default-device") defaultDevice = nextVal();
    else if (flag === "--token") sharedToken = nextVal();
    else if (flag === "--relay-token") relayToken = nextVal();
    else if (flag === "--peer-token") peerToken = nextVal();
    else if (flag === "--server-name") serverName = nextVal();
    else if (flag === "--name") deviceName = nextVal();
    else if (flag === "--readonly") readonly = true;
    else if (flag === "--no-dlp") dlp = false;
    else if (flag === "--no-open") autoOpen = false;
    else if (flag === "--json") jsonOutput = true;
    else if (flag === "--dry-run") dryRun = true;
    else if (flag === "--client") targetClient = nextVal();
    else if (flag === "--config") clientConfigPath = nextVal();
    else if (flag === "--servers") serversConfig = nextVal();
    else if (flag === "--allow-dir") {
      const v = nextVal().trim();
      if (v) allowDirs.push(v);
    } else if (flag === "--allow-tools") {
      for (const item of nextVal().split(",")) if (item.trim()) allowTools.push(item.trim());
    } else if (flag === "--deny-tools") {
      for (const item of nextVal().split(",")) if (item.trim()) denyTools.push(item.trim());
    } else if (flag === "--allow-ts-user") {
      for (const item of nextVal().split(",")) if (item.trim()) allowTsUsers.push(item.trim());
    } else if (flag === "--allow-ts-tag") {
      for (const item of nextVal().split(",")) if (item.trim()) allowTsTags.push(item.trim());
    } else if (flag === "--peer-tag") {
      for (const item of nextVal().split(",")) if (item.trim()) peerTags.push(item.trim());
    } else if (flag === "--peer") {
      const v = nextVal().trim();
      if (v) staticPeers.push(v);
    }
  }

  // Bare `pcc` / `private-desktop-mcp` with no subcommand runs the unified `up` daemon
  const resolvedCommand = command || "up";
  let resolvedTransport = transport;
  if (!resolvedTransport) {
    if (resolvedCommand === "serve") resolvedTransport = withCloud ? "hybrid" : "tailscale";
    else if (resolvedCommand === "up") resolvedTransport = tailscaleOnly ? "tailscale" : cloudOnly ? "cloudflare" : "hybrid";
    else resolvedTransport = "cloudflare";
  }
  const needsExternalGateway = !fastOnly && (withDesktopCommander || Boolean(serversConfig) || !turboEnabled);

  return {
    command: resolvedCommand,
    subarg,
    relay: relay.replace(/\/+$/, ""),
    relayExplicit,
    transport: resolvedTransport,
    port,
    hubPort,
    tsHttpsPort,
    tsDirectPort,
    tsDirect,
    exposeTailscale,
    setupTailscale,
    setupHub,
    withLocal,
    withHub,
    withCloud,
    cloudOnly,
    tailscaleOnly,
    bridgeTailnet,
    turboEnabled,
    withDesktopCommander,
    fastOnly: !needsExternalGateway,
    includeSelf,
    discoverTailscale,
    allowAllTailnetPeers,
    defaultDevice,
    sharedToken,
    relayToken,
    peerToken: peerToken || sharedToken,
    serverName,
    deviceName: deviceName || "Desktop",
    readonly,
    dlp,
    autoOpen,
    json: jsonOutput,
    dryRun,
    targetClient: targetClient || subarg,
    clientConfigPath,
    serversConfig,
    allowDirs,
    allowTools,
    denyTools,
    allowTsUsers,
    allowTsTags,
    peerTags,
    staticPeers
  };
}

const opts = parseArgs(process.argv.slice(2));
// In --json mode stdout is a machine-readable event stream; every human diagnostic goes to stderr.
setStdoutMode(opts.json ? "json" : "text");
const { trace, debug } = loggingOptions(process.argv.slice(2));
const configDir = path.join(process.env.APPDATA || path.join(os.homedir(), ".config"), "PrivateDesktopMCP");
const config = path.join(configDir, "device.json");
const hubStatePath = path.join(configDir, "hub-state.json");
const gatewayLogDir = path.join(configDir, "logs");
const gatewayLogPath = path.join(gatewayLogDir, "gateway.log");
const localBaseUrl = `http://127.0.0.1:${opts.port}/mcp`;
const localGatewayToken = crypto.randomBytes(32).toString("hex");
const policy = createPolicy({
  readonly: opts.readonly,
  allowTools: opts.allowTools,
  denyTools: opts.denyTools,
  allowDirs: opts.allowDirs,
  protectedDirs: [configDir],
  dlp: opts.dlp
});

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
let currentProxy = null;
let proxyCheckedAt = 0;
let lastProxyNotice = "";
const agents = new Map();

function remoteTransport() {
  if (!currentProxy || Date.now() - proxyCheckedAt > 10000) {
    currentProxy = resolveProxyForUrl(opts.relay);
    proxyCheckedAt = Date.now();
    if (currentProxy.mode === "unsupported") {
      throw Error(currentProxy.reason + " (use an HTTP/Mixed port via system settings or HTTPS_PROXY)");
    }
    const notice =
      currentProxy.mode === "proxy"
        ? "🌐 Proxy: " + currentProxy.source + " (" + currentProxy.description + ")"
        : currentProxy.mode === "unavailable"
          ? "⚠️ Proxy detection unavailable: " + currentProxy.reason + "; trying direct"
          : "🌐 Direct connection (" + currentProxy.source + ")";
    if (notice !== lastProxyNotice) {
      logLine(currentProxy.mode === "unavailable" ? "warn" : "info", notice);
      lastProxyNotice = notice;
    }
  }
  if (currentProxy.mode !== "proxy") return {};
  let transport = agents.get(currentProxy.url);
  if (!transport) {
    transport = { dispatcher: new ProxyAgent(currentProxy.url), wsAgent: new HttpsProxyAgent(currentProxy.url) };
    agents.set(currentProxy.url, transport);
  }
  return transport;
}

let stopping = false;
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
let allCalls = 0;
let allFails = 0;
let lastError = "";
const inflightControllers = new Map();

const tailnetBridgeHub = opts.bridgeTailnet
  ? new TailnetMeshHub({
      version: PKG_VERSION,
      statePath: hubStatePath,
      staticPeers: opts.staticPeers,
      peerToken: opts.peerToken,
      tsHttpsPort: opts.tsHttpsPort,
      tsDirectPort: opts.tsDirectPort,
      preferDirect: opts.tsDirect,
      discoverTailscale: opts.discoverTailscale,
      peerTags: opts.peerTags,
      allowAllTailnetPeers: opts.allowAllTailnetPeers
    })
  : null;

let localBridge = null;

const turboEngine = opts.turboEnabled
  ? createTurboEngine({
      policy,
      fastPathStandardTools: true,
      tailnetBridgeHub,
      fallbackForwarder: async ({ tool, arguments: args, signal }) => {
        if (!gatewayHealthy) {
          return { ok: false, error: `Upstream gateway still warming up for tool "${tool}"` };
        }
        const res = await localBridge.forwardRequest({
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: `batch-fb-${crypto.randomUUID()}`,
            method: "tools/call",
            params: { name: tool, arguments: args }
          }),
          signal
        });
        let parsed = null;
        try {
          parsed = JSON.parse(res.body || "{}");
        } catch {}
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
  localBaseUrl,
  localGatewayToken,
  policy,
  isGatewayHealthy: () => gatewayHealthy,
  turboEngine,
  version: PKG_VERSION,
  getExtraSecrets: () => [activeCreds?.token || "", opts.sharedToken || "", opts.relayToken || "", opts.peerToken || ""],
  debug,
  trace,
  inflightControllers,
  onStats: ({ failed }) => {
    allCalls++;
    sessionCalls++;
    if (failed) {
      allFails++;
      sessionFails++;
    }
  }
});

async function pushToolManifest(ws, { refreshFromGateway = false } = {}) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  try {
    const tools = await localBridge.getToolManifest({ refreshFromGateway });
    const context = collectMachineContext();
    if (tools.length > 0 && ws.readyState === WebSocket.OPEN) {
      ws.send(
        JSON.stringify({
          kind: "manifest",
          tools,
          context,
          turbo: Boolean(turboEngine),
          gatewayReady: gatewayHealthy || Boolean(turboEngine)
        })
      );
      if (debug) logLine("debug", `⚡ Pushed ${tools.length} tools + Turn-0 workspace context to edge cache`);
    }
  } catch {}
}

function saved() {
  try {
    return JSON.parse(fs.readFileSync(config, "utf8"));
  } catch {
    return null;
  }
}

function store(x) {
  fs.mkdirSync(path.dirname(config), { recursive: true, mode: 0o700 });
  fs.writeFileSync(config, JSON.stringify(x, null, 2), { mode: 0o600 });
}

function forget() {
  try {
    fs.unlinkSync(config);
  } catch {}
}

function rotateLogIfNeeded(filePath) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  try {
    const stat = fs.statSync(filePath);
    if (stat.size >= MAX_GATEWAY_LOG_BYTES) {
      try {
        fs.unlinkSync(filePath + ".1");
      } catch {}
      fs.renameSync(filePath, filePath + ".1");
    }
  } catch {}
}

function tryOpenBrowser(url) {
  if (!opts.autoOpen || !process.stdout.isTTY || process.env.CI) return;
  try {
    let cmd;
    let args;
    if (process.platform === "win32") {
      cmd = "cmd.exe";
      args = ["/c", "start", "", url];
    } else if (process.platform === "darwin") {
      cmd = "open";
      args = [url];
    } else {
      cmd = "xdg-open";
      args = [url];
    }
    const p = spawn(cmd, args, { stdio: "ignore", detached: true, windowsHide: true });
    p.on("error", () => {});
    p.unref();
  } catch {}
}

function reportDevice(creds, { tsNode = null, hubHandle = null } = {}) {
  const ctx = collectMachineContext();
  logLine("info", "━━━━━━━━━━━━━━━━ PCC TURBO READY ━━━━━━━━━━━━━━━━━");
  logLine("info", `Computer: ${opts.deviceName} | User: ${ctx.username || os.userInfo().username} | OS: ${process.platform}/${process.arch} | Node: ${process.version}`);
  logLine("info", `Workspace: ${ctx.cwd}${ctx.gitBranch ? ` (git: ${ctx.gitBranch})` : ""}`);
  if (creds?.deviceId) {
    logLine("info", `Gemini / Cloud MCP URL: ${opts.relay}/mcp  (OAuth Client ID/Secret: leave blank)`);
    logLine("info", `Device ID: ${creds.deviceId}`);
  }
  if (tsNode) {
    logLine("info", `Tailscale P2P (${tsNode.mode}): ${tsNode.endpointUrl}`);
  }
  if (hubHandle) {
    logLine("info", `Tailnet Mesh Hub (${hubHandle.mode}): ${hubHandle.endpointUrl}`);
  }
  logLine(
    "info",
    "Engine: " +
      (turboEngine ? `TURBO In-Process (${hasRipgrep() ? "ripgrep+native" : "native-async"}, 0 external processes)` : "Gateway-Only") +
      (opts.fastOnly ? "" : ` + Desktop Commander (${gatewayHealthy ? "READY" : "warming up"})`) +
      (opts.bridgeTailnet ? " + Cloud-to-Tailnet Bridge" : "")
  );
  logLine(
    "info",
    "Mode: " +
      (trace ? "TRACE" : debug ? "DEBUG" : "LIVE") +
      " | Policy: " +
      (policy.readonly ? "READONLY" : "FULL") +
      " | DLP: " +
      (policy.dlp ? "ON" : "OFF") +
      (policy.allowDirs.length ? " | AllowDirs: " + policy.allowDirs.length : "")
  );
  logLine("info", "Return to Gemini Web or your AI client; keep this terminal running. Ctrl+C to stop.");
  logLine("info", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
}

let relayTokenWithheldNoticed = false;

// The Tailscale bearer token is only attached to relays that can actually
// verify it (Tailnet Hub / loopback). The public Cloudflare Worker never asks
// for it, so forwarding it there would leak a tailnet secret; a relay outside
// the tailnet must opt in explicitly with --relay-token.
function relayAuthHeaders(extra = {}) {
  const headers = { ...extra };
  const relayToken = String(opts.relayToken || "").trim();
  const sharedToken = String(opts.sharedToken || "").trim();
  const token = relayToken || (relayAcceptsSharedToken(opts.relay) ? sharedToken : "");
  if (token) headers.authorization = "Bearer " + token;
  else if (sharedToken && !relayToken && !relayTokenWithheldNoticed) {
    relayTokenWithheldNoticed = true;
    logLine(
      "warn",
      "Tailscale bearer token withheld: " +
        opts.relay +
        " is not on the tailnet. Pass --relay-token if this relay requires a bearer."
    );
  }
  return headers;
}

async function post(route, data) {
  const { dispatcher } = remoteTransport();
  const r = await fetch(opts.relay + route, {
    method: "POST",
    headers: relayAuthHeaders({ "content-type": "application/json" }),
    body: JSON.stringify(data),
    signal: AbortSignal.timeout(12000),
    ...(dispatcher ? { dispatcher } : {})
  });
  const j = await r.json();
  if (!r.ok) throw Error(j.error || "HTTP " + r.status);
  return j;
}

async function pair() {
  const v = await post("/relay/pair/start", { name: opts.deviceName });
  logLine("info", "🔑 New device pairing requested");
  if (opts.json) {
    console.log(
      JSON.stringify({
        event: "pairing_required",
        deviceName: opts.deviceName,
        code: v.code,
        approvalUrl: v.approvalUrl,
        pairId: v.pairId,
        expiresIn: v.expiresIn || 3600
      })
    );
  } else {
    console.log(
      "\nNEW DEVICE: " +
        opts.deviceName +
        "\nPAIRING CODE: " +
        v.code +
        "\nPlease visit " +
        v.approvalUrl +
        " and approve the matching code.\nWaiting for approval (60 minutes)...\n"
    );
  }
  tryOpenBrowser(v.approvalUrl);
  for (let i = 0; i < 720 && !stopping; i++) {
    await sleep(5000);
    let r;
    try {
      r = await post("/relay/pair/poll", { pairId: v.pairId, proof: v.proof });
    } catch (e) {
      if (/expired|invalid/i.test(e.message)) throw e;
      continue;
    }
    if (r.status === "approved") {
      const credentials = { deviceId: r.deviceId, token: r.token };
      store(credentials);
      logLine("info", "✅ Device approved; credentials saved locally.");
      if (opts.json) {
        console.log(JSON.stringify({ event: "pairing_approved", deviceId: r.deviceId, deviceName: opts.deviceName }));
      }
      return credentials;
    }
  }
  throw Error("Pairing timed out. Re-run the command.");
}

async function portOpen(withToken = false) {
  if (withToken) {
    const r = await fetch(`http://127.0.0.1:${opts.port}/healthz`, {
      headers: { authorization: "Bearer " + localGatewayToken },
      signal: AbortSignal.timeout(1500)
    });
    return r.status === 200;
  }
  const r = await fetch(localBaseUrl, { signal: AbortSignal.timeout(1500) });
  return r.status > 0;
}

function abortAllInflight(reason) {
  for (const [id, controller] of inflightControllers) {
    inflightControllers.delete(id);
    try {
      controller.abort(new Error(reason));
    } catch {}
  }
}

async function startGateway({ checkOccupied = true, background = false } = {}) {
  if (opts.fastOnly) {
    logLine("info", "⚡ Native Turbo Engine ready (<30ms, zero external gateway processes; pass --with-dc for legacy Desktop Commander)");
    return;
  }
  if (!Number.isInteger(opts.port) || opts.port < 1024 || opts.port > 65535) {
    throw Error("Invalid port: " + opts.port);
  }
  if (checkOccupied) {
    try {
      if (await portOpen(false)) {
        throw Error(`Port ${opts.port} is already occupied. Stop the other MCP gateway or pass --port <port>.`);
      }
    } catch (e) {
      if (/occupied/.test(e.message)) throw e;
    }
  }

  logLine(
    "info",
    (background ? "🚀 Warming up Desktop Commander gateway in background" : "🚀 Starting local MCP gateway (Desktop Commander") +
      (opts.serversConfig ? " + extra servers" : "") +
      (background ? "..." : ")...")
  );
  rotateLogIfNeeded(gatewayLogPath);
  const fd = fs.openSync(gatewayLogPath, "a", 0o600);
  const spawned = spawn(process.execPath, [path.join(root, "gateway.mjs")], {
    cwd: root,
    stdio: ["ignore", fd, fd],
    windowsHide: true,
    env: {
      ...process.env,
      MCP_PORT: String(opts.port),
      MCP_LOCAL_TOKEN: localGatewayToken,
      ...(opts.serversConfig ? { PCC_MCP_CONFIG: path.resolve(opts.serversConfig) } : {})
    }
  });
  fs.closeSync(fd);
  child = spawned;
  gatewayHealthy = false;
  logLine("info", "Gateway PID: " + spawned.pid + " | diagnostic log: " + gatewayLogPath);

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
      if (spawned.exitCode !== null) {
        throw Error("Gateway exited unexpectedly. See " + gatewayLogPath);
      }
      try {
        if (await portOpen(true)) {
          gatewayHealthy = true;
          gatewayRestartCount = 0;
          logLine("info", `🔌 Local MCP gateway ready (127.0.0.1:${opts.port})`);
          if (socket && socket.readyState === WebSocket.OPEN) {
            pushToolManifest(socket, { refreshFromGateway: true }).catch(() => {});
          }
          return;
        }
      } catch {}
      await sleep(500);
    }
    if (!stopping) throw Error(`Gateway failed to listen on port ${opts.port}.`);
  };

  if (background) {
    waitReady().catch((e) => {
      if (!stopping) logLine("warn", "⚠️ Background gateway warm-up warning: " + sanitizeText(e.message, 180));
    });
    return;
  }
  await waitReady();
}

function scheduleGatewayRestart() {
  if (stopping || gatewayRestartPromise || opts.fastOnly) return;
  gatewayRestartCount++;
  const delayMs = Math.min(30000, 1000 * 2 ** Math.min(4, gatewayRestartCount - 1));
  logLine("warn", `🔄 Restarting local MCP gateway in ${Math.ceil(delayMs / 1000)}s (restart #${gatewayRestartCount})...`);
  gatewayRestartPromise = (async () => {
    await sleep(delayMs);
    if (stopping) return;
    try {
      await startGateway({ checkOccupied: false });
      logLine("info", "✅ Local MCP gateway recovered.");
    } catch (e) {
      logLine("error", "Local MCP gateway restart failed: " + sanitizeText(e.message, 200));
    } finally {
      gatewayRestartPromise = null;
      if (!stopping && !gatewayHealthy && !child) {
        scheduleGatewayRestart();
      }
    }
  })();
}

function stopGateway() {
  gatewayHealthy = false;
  abortAllInflight("Connector shutting down");
  try {
    turboEngine?.shutdown?.();
  } catch {}
  if (child?.pid) {
    if (process.platform === "win32") {
      spawnSync("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true, timeout: 8000 });
    } else {
      try {
        child.kill("SIGTERM");
      } catch {}
    }
    child = null;
  }
}

async function respond(ws, msg) {
  const result = await localBridge.forwardRequest({
    id: msg.id,
    method: msg.method || "POST",
    headers: msg.headers || {},
    body: msg.body || "",
    timeoutMs: 70000,
    maxBytes: 8 * 1024 * 1024
  });
  const response = {
    kind: "response",
    id: msg.id,
    status: result.status,
    headers: result.headers,
    body: result.body
  };
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(response));
  else logLine("warn", "    ↳ Response cannot be delivered: relay socket is not open");
}

async function connect(creds, { onHealthy, tsNode = null, hubHandle = null } = {}) {
  return new Promise((resolve) => {
    const { wsAgent } = remoteTransport();
    const attempt = ++connectionAttempt;
    const opening = Date.now();
    logLine("info", "🌐 Connecting to Cloudflare relay (attempt #" + attempt + ")...");

    const ws = new WebSocket(opts.relay.replace(/^https:/, "wss:").replace(/^http:/, "ws:") + "/relay/ws", {
      headers: {
        Authorization: "Bearer " + creds.token,
        "X-Device-ID": creds.deviceId,
        "X-Device-Platform": process.platform,
        "X-Device-Arch": process.arch,
        "X-Device-Node": process.version,
        "X-Device-Version": PKG_VERSION,
        "X-Device-Mode": policy.readonly ? "READONLY" : "FULL"
      },
      perMessageDeflate: true,
      handshakeTimeout: 15000,
      ...(wsAgent ? { agent: wsAgent } : {})
    });
    socket = ws;

    let status = 0;
    let awaitingPong = false;
    let heartbeatTimer = null;
    let healthyTimer = null;

    const clearTimers = () => {
      if (heartbeatTimer) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
      if (healthyTimer) {
        clearTimeout(healthyTimer);
        healthyTimer = null;
      }
    };

    ws.on("open", () => {
      connectedSince = Date.now();
      sessionCalls = 0;
      sessionFails = 0;
      lastError = "";
      awaitingPong = false;

      healthyTimer = setTimeout(() => {
        if (ws.readyState === WebSocket.OPEN) onHealthy?.();
      }, 10000);
      healthyTimer.unref?.();

      heartbeatTimer = setInterval(() => {
        if (ws.readyState !== WebSocket.OPEN) return;
        if (awaitingPong) {
          logLine("warn", "⚠️ Relay heartbeat timed out (half-open socket detected); forcing reconnect...");
          clearTimers();
          try {
            ws.terminate();
          } catch {}
          return;
        }
        awaitingPong = true;
        try {
          ws.ping();
        } catch {
          try {
            ws.terminate();
          } catch {}
        }
      }, HEARTBEAT_INTERVAL_MS);
      heartbeatTimer.unref?.();

      // Push initial tool manifest immediately so Cloudflare Edge serves tools/list in <2ms!
      pushToolManifest(ws, { refreshFromGateway: gatewayHealthy }).catch(() => {});

      logLine("info", "✅ Cloudflare relay connected in " + formatElapsed(Date.now() - opening));
      reportDevice(creds, { tsNode, hubHandle });
      const connectedLine = "CONNECTED. Your AI client can now use this device. Ctrl+C to disconnect.";
      if (opts.json) console.error(connectedLine);
      else console.log(connectedLine);
    });

    ws.on("pong", () => {
      awaitingPong = false;
    });

    ws.on("unexpected-response", (_req, res) => {
      status = res.statusCode;
      res.resume();
      lastError = "HTTP " + status;
      logLine("error", "Relay handshake rejected: HTTP " + status);
    });

    ws.on("message", (data) => {
      awaitingPong = false;
      const text = String(data);
      if (text === "pong") return;
      let m;
      try {
        m = JSON.parse(text);
      } catch {
        if (debug) logLine("debug", "Ignored invalid relay JSON message");
        return;
      }
      if (m.kind === "pong") {
        awaitingPong = false;
        return;
      }
      if (m.kind === "ping") {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(
            JSON.stringify({
              kind: "pong",
              id: m.id,
              uptimeMs: connectedSince ? Date.now() - connectedSince : 0,
              gatewayReady: gatewayHealthy || Boolean(turboEngine),
              turboReady: Boolean(turboEngine),
              mode: policy.readonly ? "READONLY" : "FULL",
              version: PKG_VERSION
            })
          );
        }
        return;
      }
      if (m.kind === "cancel" && m.id) {
        const ctrl = inflightControllers.get(m.id);
        if (ctrl) {
          logLine("warn", "🛑 [" + shortCallId(m.id) + "] Aborting in-flight call (client cancelled/timed out)");
          try {
            ctrl.abort(new Error("Cancelled by client"));
          } catch {}
        }
        return;
      }
      if (m.kind === "request") {
        respond(ws, m).catch((e) => logLine("error", "Request handler: " + sanitizeText(e.message, 240)));
      }
    });

    ws.on("error", (e) => {
      lastError = sanitizeText(e.message, 180);
      logLine("error", "Relay network error: " + lastError);
    });

    ws.on("close", (code, reason) => {
      clearTimers();
      socket = null;
      const uptime = connectedSince ? formatElapsed(Date.now() - connectedSince) : "not established";
      logLine(
        "warn",
        "🔌 Relay disconnected | code=" + code + " | session uptime=" + uptime + " | calls=" + sessionCalls + " | failures=" + sessionFails
      );
      if (lastError) logLine("warn", "    ↳ Last network error: " + lastError);
      if (reason?.length) logLine("warn", "    ↳ Close reason: " + sanitizeText(reason.toString(), 100));
      connectedSince = 0;
      resolve({ unauthorized: status === 401 || code === 1008 });
    });
  });
}

function summarizeTailscaleForDiagnostics(ts) {
  if (!ts) return { installed: false, running: false };
  const urls = ts.running
    ? buildTailscaleNodeUrls(ts, { httpsPort: opts.tsHttpsPort, directPort: opts.tsDirectPort })
    : { httpsMcpUrl: "", directMcpUrl: "", preferredMcpUrl: "" };
  const onlinePeers = (ts.peers || []).filter((p) => p.online);
  const sameUserOnlinePeers = onlinePeers.filter((p) => p.isSameUser);
  return {
    installed: Boolean(ts.installed),
    running: Boolean(ts.running),
    backendState: ts.backendState || "Unknown",
    magicDnsSuffix: ts.magicDnsSuffix || "",
    httpsEnabled: Boolean(ts.httpsEnabled),
    self: ts.self
      ? {
          hostName: ts.self.hostName,
          dnsName: ts.self.dnsName,
          ipv4: ts.self.ipv4,
          os: ts.self.os,
          loginName: ts.self.loginName,
          isTagged: ts.self.isTagged
        }
      : null,
    onlinePeersCount: onlinePeers.length,
    sameUserOnlinePeersCount: sameUserOnlinePeers.length,
    suggestedNodeUrl: urls.preferredMcpUrl || null,
    error: ts.error || null
  };
}

async function runDoctor() {
  const checkTailscaleOnly = opts.transport === "tailscale";
  let healthy = true;
  let proxyInfo = { mode: "unknown", source: "unknown" };
  let transport = {};

  if (!checkTailscaleOnly) {
    try {
      const p = resolveProxyForUrl(opts.relay);
      proxyInfo = { mode: p.mode, source: p.source, description: p.description || "", reason: p.reason || "" };
      if (p.mode === "unsupported") healthy = false;
      else if (p.mode === "proxy") transport = { dispatcher: new ProxyAgent(p.url) };
    } catch (e) {
      proxyInfo = { mode: "error", source: "system", reason: e.message };
      healthy = false;
    }
  } else {
    proxyInfo = { mode: "direct", source: "tailscale-bypass" };
  }

  let relayStatus = checkTailscaleOnly ? { ok: true, skipped: true } : { ok: false };
  if (!checkTailscaleOnly) {
    try {
      const t0 = Date.now();
      const res = await fetch(opts.relay + "/relay/status", {
        headers: relayAuthHeaders(),
        signal: AbortSignal.timeout(8000),
        ...transport
      });
      const body = await res.json();
      relayStatus = {
        ok: res.ok && Boolean(body?.ok),
        httpStatus: res.status,
        latencyMs: Date.now() - t0,
        workerVersion: body?.version || "unknown",
        protocol: body?.protocol || 1,
        features: Array.isArray(body?.features) ? body.features : []
      };
      if (!relayStatus.ok) healthy = false;
    } catch (e) {
      relayStatus = { ok: false, error: sanitizeText(e.message, 140) };
      healthy = false;
    }
  }

  const tsRaw = getTailscaleStatus();
  const tailscaleInfo = summarizeTailscaleForDiagnostics(tsRaw);
  if (opts.transport === "tailscale" || opts.transport === "hybrid") {
    if (!tailscaleInfo.running) healthy = false;
  }

  const creds = saved();
  let localPortOccupied = false;
  let localHttpStatus = 0;
  try {
    localHttpStatus = (await fetch(localBaseUrl, { signal: AbortSignal.timeout(1500) })).status;
    localPortOccupied = localHttpStatus > 0;
  } catch {
    localPortOccupied = false;
  }

  const recommendedTransports = [];
  if (tailscaleInfo.running && relayStatus.ok && !relayStatus.skipped) recommendedTransports.push("up");
  if (tailscaleInfo.running) recommendedTransports.push("tailscale", "hub");
  if (relayStatus.ok && !relayStatus.skipped) recommendedTransports.push("cloudflare");

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          ok: healthy,
          version: PKG_VERSION,
          transport: opts.transport,
          runtime: { node: process.version, platform: process.platform, arch: process.arch },
          turbo: { enabled: opts.turboEnabled, ripgrep: hasRipgrep() },
          relay: opts.relay,
          proxy: proxyInfo,
          relayStatus,
          tailscale: tailscaleInfo,
          recommendedTransports,
          paired: Boolean(creds?.deviceId),
          deviceId: creds?.deviceId ? String(creds.deviceId).slice(0, 8) + "…" : null,
          localPort: opts.port,
          localPortOccupied,
          policy: {
            readonly: policy.readonly,
            dlp: policy.dlp,
            allowDirsCount: policy.allowDirs.length
          }
        },
        null,
        2
      )
    );
    if (!healthy) process.exitCode = 1;
    return;
  }

  console.log(`Private Desktop MCP Doctor (v${PKG_VERSION})`);
  console.log("─".repeat(48));
  console.log("Node.js:", process.version, `(${process.platform}/${process.arch})`);
  console.log("Turbo Engine:", opts.turboEnabled ? `ENABLED (${hasRipgrep() ? "ripgrep + native" : "native-async"})` : "disabled");
  console.log("Relay URL:", opts.relay);
  console.log(
    "Proxy:",
    proxyInfo.mode === "proxy"
      ? `${proxyInfo.source} (${proxyInfo.description})`
      : `${proxyInfo.mode} (${proxyInfo.source}${proxyInfo.reason ? ": " + proxyInfo.reason : ""})`
  );
  if (!relayStatus.skipped) {
    if (relayStatus.ok) {
      console.log(
        `Relay Status: OK (HTTP ${relayStatus.httpStatus}, ${relayStatus.latencyMs}ms, worker v${relayStatus.workerVersion}, features: ${relayStatus.features.join(",") || "legacy"})`
      );
    } else {
      console.log("Relay Status: UNREACHABLE -", relayStatus.error || `HTTP ${relayStatus.httpStatus || 0}`);
    }
  }
  if (tailscaleInfo.running) {
    console.log(
      `Tailscale: RUNNING (${tailscaleInfo.self?.dnsName || tailscaleInfo.self?.ipv4}, HTTPS: ${tailscaleInfo.httpsEnabled ? "ON" : "OFF"}, same-user online peers: ${tailscaleInfo.sameUserOnlinePeersCount}/${tailscaleInfo.onlinePeersCount})`
    );
    if (tailscaleInfo.suggestedNodeUrl) {
      console.log("Tailscale Node URL:", tailscaleInfo.suggestedNodeUrl);
    }
  } else {
    console.log(
      "Tailscale:",
      tailscaleInfo.installed ? `NOT RUNNING (${tailscaleInfo.backendState})` : "not installed"
    );
  }
  console.log("Device Pairing:", creds ? `paired (id=${String(creds.deviceId || "").slice(0, 8)}…)` : "not paired");
  console.log(`Local Port ${opts.port}:`, localPortOccupied ? `occupied (HTTP ${localHttpStatus})` : "free");
  console.log("Policy:", policy.readonly ? "READONLY" : "FULL", "| DLP:", policy.dlp ? "ON" : "OFF");
  if (!healthy) process.exitCode = 1;
}

function runReport() {
  const p = resolveProxyForUrl(opts.relay);
  const creds = saved();
  const tsSummary = summarizeTailscaleForDiagnostics(getTailscaleStatus());
  let gatewayLogTail = [];
  try {
    const raw = fs.readFileSync(gatewayLogPath, "utf8");
    gatewayLogTail = raw
      .split(/\r?\n/)
      .slice(-20)
      .filter(Boolean)
      .map((line) => sanitizeText(line, 240));
  } catch {}

  const report = {
    generatedAt: new Date().toISOString(),
    version: PKG_VERSION,
    runtime: { node: process.version, platform: process.platform, arch: process.arch },
    turbo: { enabled: opts.turboEnabled, ripgrep: hasRipgrep() },
    relay: opts.relay,
    port: opts.port,
    paired: Boolean(creds?.deviceId),
    proxy: {
      mode: p.mode,
      source: p.source,
      description: p.description || "",
      reason: p.reason || ""
    },
    tailscale: tsSummary,
    policy: {
      readonly: policy.readonly,
      dlp: policy.dlp,
      allowToolsCount: policy.allowTools.size,
      denyToolsCount: policy.denyTools.size,
      allowDirsCount: policy.allowDirs.length
    },
    recentGatewayLogTail: gatewayLogTail
  };
  console.log(JSON.stringify(report, null, 2));
}

async function runBench() {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "pcc-bench-"));
  const files = [];
  const fileCount = 24;
  for (let i = 0; i < fileCount; i++) {
    const f = path.join(tmpDir, `sample-${i}.txt`);
    await fsp.writeFile(f, `line1 file ${i}\nneedle_token_${i % 4} benchmark payload\nline3 end\n`, "utf8");
    files.push(f);
  }

  // Baseline: simulated HTTP loopback gateway hop (even faster than real Desktop Commander + stdio!)
  const baselineServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", async () => {
      const rpc = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      const content = await fsp.readFile(rpc.params.arguments.path, "utf8");
      res.writeHead(200, { "content-type": "application/json" }).end(
        JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: content }] } })
      );
    });
  });
  await new Promise((r) => baselineServer.listen(0, "127.0.0.1", r));
  const baselineUrl = `http://127.0.0.1:${baselineServer.address().port}/mcp`;

  const benchPolicy = createPolicy({ readonly: true, dlp: true });
  const benchTurbo = createTurboEngine({ policy: benchPolicy });
  const turboBridge = createLocalBridge({
    localBaseUrl: baselineUrl,
    localGatewayToken: "",
    policy: benchPolicy,
    isGatewayHealthy: () => true,
    turboEngine: benchTurbo,
    log: () => {}
  });
  const legacyBridge = createLocalBridge({
    localBaseUrl: baselineUrl,
    localGatewayToken: "",
    policy: benchPolicy,
    isGatewayHealthy: () => true,
    turboEngine: null,
    log: () => {}
  });

  try {
    // Warmup
    await legacyBridge.forwardRequest({ body: JSON.stringify({ jsonrpc: "2.0", id: 0, method: "tools/call", params: { name: "read_file", arguments: { path: files[0] } } }) });
    await turboBridge.forwardRequest({ body: JSON.stringify({ jsonrpc: "2.0", id: 0, method: "tools/call", params: { name: "read_file", arguments: { path: files[0] } } }) });

    // 1. 24 sequential reads via legacy HTTP hop vs 1 turbo_read_files parallel call
    const t0 = performance.now();
    for (let i = 0; i < fileCount; i++) {
      await legacyBridge.forwardRequest({
        body: JSON.stringify({ jsonrpc: "2.0", id: i + 1, method: "tools/call", params: { name: "read_file", arguments: { path: files[i] } } })
      });
    }
    const legacySeqMs = performance.now() - t0;

    const t1 = performance.now();
    await turboBridge.forwardRequest({
      body: JSON.stringify({ jsonrpc: "2.0", id: 100, method: "tools/call", params: { name: "turbo_read_files", arguments: { paths: files } } })
    });
    const turboMultiReadMs = performance.now() - t1;

    // 2. Single read_file fast-path latency (50 iterations)
    const t2 = performance.now();
    for (let i = 0; i < 50; i++) {
      await legacyBridge.forwardRequest({
        body: JSON.stringify({ jsonrpc: "2.0", id: i + 200, method: "tools/call", params: { name: "read_file", arguments: { path: files[i % fileCount] } } })
      });
    }
    const legacySingleAvgMs = (performance.now() - t2) / 50;

    const t3 = performance.now();
    for (let i = 0; i < 50; i++) {
      await turboBridge.forwardRequest({
        body: JSON.stringify({ jsonrpc: "2.0", id: i + 300, method: "tools/call", params: { name: "read_file", arguments: { path: files[i % fileCount] } } })
      });
    }
    const turboSingleAvgMs = (performance.now() - t3) / 50;

    // 3. turbo_search + turbo_sysinfo
    const t4 = performance.now();
    const searchOut = await turboBridge.forwardRequest({
      body: JSON.stringify({ jsonrpc: "2.0", id: 400, method: "tools/call", params: { name: "turbo_search", arguments: { path: tmpDir, query: "needle_token_0" } } })
    });
    const turboSearchMs = performance.now() - t4;
    const searchParsed = JSON.parse(searchOut.body)?.result?.structuredContent;

    const t5 = performance.now();
    await turboBridge.forwardRequest({
      body: JSON.stringify({ jsonrpc: "2.0", id: 500, method: "tools/call", params: { name: "turbo_sysinfo", arguments: { include_disk: false } } })
    });
    const turboSysinfoMs = performance.now() - t5;

    const summary = {
      ok: true,
      version: PKG_VERSION,
      ripgrep: hasRipgrep(),
      benchmarks: {
        singleReadLegacyHttpMs: Number(legacySingleAvgMs.toFixed(3)),
        singleReadTurboMs: Number(turboSingleAvgMs.toFixed(3)),
        singleReadSpeedup: Number((legacySingleAvgMs / Math.max(0.01, turboSingleAvgMs)).toFixed(1)),
        multiFile24LegacySequentialMs: Number(legacySeqMs.toFixed(2)),
        multiFile24TurboParallelMs: Number(turboMultiReadMs.toFixed(2)),
        multiFile24Speedup: Number((legacySeqMs / Math.max(0.01, turboMultiReadMs)).toFixed(1)),
        turboSearchMs: Number(turboSearchMs.toFixed(2)),
        turboSearchEngine: searchParsed?.engine || "unknown",
        turboSysinfoMs: Number(turboSysinfoMs.toFixed(2))
      }
    };

    if (opts.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      console.log(`Private Desktop MCP Turbo Benchmark (v${PKG_VERSION})`);
      console.log("─".repeat(58));
      console.log(`Single read_file:        ${summary.benchmarks.singleReadTurboMs}ms (turbo) vs ${summary.benchmarks.singleReadLegacyHttpMs}ms (HTTP hop)  → ${summary.benchmarks.singleReadSpeedup}x faster`);
      console.log(`24-file batch read:      ${summary.benchmarks.multiFile24TurboParallelMs}ms (turbo) vs ${summary.benchmarks.multiFile24LegacySequentialMs}ms (24x HTTP) → ${summary.benchmarks.multiFile24Speedup}x faster`);
      console.log(`turbo_search (${summary.benchmarks.turboSearchEngine}): ${summary.benchmarks.turboSearchMs}ms`);
      console.log(`turbo_sysinfo:           ${summary.benchmarks.turboSysinfoMs}ms`);
      console.log("Note: Real-world WAN speedup with Desktop Commander + stdio IPC + relay_batch is even higher.");
    }
  } finally {
    await new Promise((r) => baselineServer.close(() => r()));
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
}

function resolveSetupEndpoint() {
  if (opts.relayExplicit) {
    return { url: opts.relay, mode: "custom-relay" };
  }
  if (opts.setupHub) {
    if (opts.exposeTailscale || opts.setupTailscale) {
      const ts = getTailscaleStatus();
      if (!ts.running) {
        throw new Error(`Tailscale is not running (${ts.backendState}). Start Tailscale or omit --expose-tailscale.`);
      }
      const urls = buildTailscaleNodeUrls(ts, { httpsPort: opts.tsHttpsPort, directPort: opts.tsDirectPort });
      const base = opts.tsDirect ? urls.directBase : urls.preferredBase;
      if (!base) throw new Error("Unable to determine Tailscale hub URL.");
      return { url: base, mode: "tailscale-hub" };
    }
    return { url: `http://127.0.0.1:${opts.hubPort}`, mode: "local-hub" };
  }
  if (opts.setupTailscale) {
    const ts = getTailscaleStatus();
    if (!ts.running) {
      throw new Error(`Tailscale is not running (${ts.backendState}). Run \`tailscale up\` or pass --relay <url>.`);
    }
    const urls = buildTailscaleNodeUrls(ts, { httpsPort: opts.tsHttpsPort, directPort: opts.tsDirectPort });
    const base = opts.tsDirect ? urls.directBase : urls.preferredBase;
    if (!base) throw new Error("Unable to determine Tailscale node URL (no MagicDNS name or IPv4 found).");
    return { url: base, mode: "tailscale-node" };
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

  let resolvedEndpoint;
  try {
    resolvedEndpoint = resolveSetupEndpoint();
  } catch (e) {
    if (opts.json) console.log(JSON.stringify({ ok: false, error: e.message }, null, 2));
    else console.error(`❌ ${e.message}`);
    process.exitCode = 1;
    return;
  }

  const clients = target === "all" ? SUPPORTED_CLIENTS : [target];
  const results = [];
  for (const client of clients) {
    try {
      const res = configureMcpClient({
        client,
        relayUrl: resolvedEndpoint.url,
        serverName: opts.serverName || undefined,
        bearerToken: opts.sharedToken || "",
        configPath: clients.length === 1 && opts.clientConfigPath ? opts.clientConfigPath : undefined,
        dryRun: opts.dryRun
      });
      results.push({ ...res, endpointMode: resolvedEndpoint.mode });
    } catch (e) {
      results.push({ ok: false, client, error: e.message });
      process.exitCode = 1;
    }
  }

  if (opts.json) {
    console.log(JSON.stringify(clients.length === 1 ? results[0] : { ok: results.every((r) => r.ok), results }, null, 2));
    return;
  }

  for (const r of results) {
    if (!r.ok) {
      console.error(`❌ [${r.client}] ${r.error}`);
      continue;
    }
    console.log(`${r.dryRun ? "🔍 [DRY-RUN]" : "✅"} [${r.client}] ${r.action.toUpperCase()} (${r.endpointMode}) → ${r.path}`);
    if (r.dryRun) {
      console.log(r.preview.trimEnd());
    }
  }
}

async function startTailscaleTransport({ optional = false } = {}) {
  const tsStatus = getTailscaleStatus();
  if (!tsStatus?.running) {
    if (optional) {
      logLine("info", `ℹ️ Tailscale not active (${tsStatus?.backendState || "NotInstalled"}); continuing with Cloudflare relay only.`);
      return null;
    }
    throw new Error(
      `Tailscale is not running (state=${tsStatus?.backendState || "unknown"}${tsStatus?.error ? ": " + tsStatus.error : ""}). Run \`tailscale up\` first.`
    );
  }
  const handle = await startTailscaleNodeServer({
    tsStatus,
    localBridge,
    deviceName: opts.deviceName,
    cliVersion: PKG_VERSION,
    policyMode: policy.readonly ? "READONLY" : "FULL",
    machineContext: collectMachineContext(),
    isGatewayHealthy: () => gatewayHealthy || Boolean(turboEngine),
    preferDirect: opts.tsDirect,
    httpsPort: opts.tsHttpsPort,
    directPort: opts.tsDirectPort,
    allowedUsers: opts.allowTsUsers,
    allowedTags: opts.allowTsTags,
    sharedToken: opts.sharedToken
  });
  tailscaleNodeHandle = handle;
  logLine("info", `🔒 Tailscale node ready (${handle.mode}): ${handle.endpointUrl}`);
  if (opts.json) {
    console.log(
      JSON.stringify({
        event: "tailscale_node_ready",
        mode: handle.mode,
        deviceName: handle.name,
        nodeId: handle.nodeId,
        endpointUrl: handle.endpointUrl,
        turbo: Boolean(turboEngine),
        policy: policy.readonly ? "READONLY" : "FULL"
      })
    );
  }
  return handle;
}

async function startOptionalEmbeddedHub() {
  if (!opts.withHub) return null;
  const localDevice = {
    id: "local:" + os.hostname().toLowerCase(),
    name: opts.deviceName,
    hostName: os.hostname(),
    platform: process.platform,
    arch: process.arch,
    mode: policy.readonly ? "READONLY" : "FULL",
    isGatewayHealthy: () => gatewayHealthy || Boolean(turboEngine),
    localBridge
  };
  const handle = await startTailnetMeshHubServer({
    port: opts.hubPort,
    exposeTailscale: false,
    sharedToken: opts.sharedToken,
    hubOptions: {
      version: PKG_VERSION,
      statePath: hubStatePath,
      staticPeers: opts.staticPeers,
      localDevice,
      peerToken: opts.peerToken,
      tsHttpsPort: opts.tsHttpsPort,
      tsDirectPort: opts.tsDirectPort,
      preferDirect: opts.tsDirect,
      discoverTailscale: opts.discoverTailscale,
      includeSelfPeer: opts.includeSelf,
      peerTags: opts.peerTags,
      allowAllTailnetPeers: opts.allowAllTailnetPeers,
      defaultDevice: opts.defaultDevice
    }
  });
  tailnetHubHandle = handle;
  logLine("info", `🕸️  Embedded Tailnet Mesh Hub ready: ${handle.endpointUrl}`);
  if (opts.json) {
    console.log(
      JSON.stringify({
        event: "tailnet_hub_ready",
        mode: handle.mode,
        endpointUrl: handle.endpointUrl,
        adminUrl: handle.adminUrl,
        onlineDevices: handle.hub.getDevicesList().filter((d) => d.online).length
      })
    );
  }
  return handle;
}

async function runServeOnly() {
  logLine("info", `╔══════════════ PCC TAILSCALE NODE v${PKG_VERSION} ══════════════╗`);
  logLine(
    "info",
    "Transport: TAILSCALE | Engine: " +
      (turboEngine ? "TURBO" : "GATEWAY") +
      " | Logging: " +
      (trace ? "TRACE" : debug ? "DEBUG" : "LIVE") +
      " | Policy: " +
      (policy.readonly ? "READONLY" : "FULL") +
      " | DLP: " +
      (policy.dlp ? "ON" : "OFF")
  );
  if (trace) logLine("warn", "TRACE mode can display private user content in this terminal; do not share these logs.");
  logLine("info", "╚═══════════════════════════════════════════════════════════╝");
  try {
    // Instant ready when Turbo Engine is enabled; Desktop Commander warms up in the background!
    await startGateway({ background: Boolean(turboEngine) });
    const tsNode = await startTailscaleTransport({ optional: false });
    const hubHandle = await startOptionalEmbeddedHub();
    reportDevice(null, { tsNode, hubHandle });
    const readyLine = `SERVING OVER TAILSCALE at ${tsNode.endpointUrl} (Ctrl+C to stop).`;
    if (opts.json) {
      console.error(readyLine);
    } else {
      console.log(readyLine);
      console.log("Tip: Want Cloud Gemini/Claude Web access too? Run `private-desktop-mcp up` (or `serve --cloud`).");
    }
    await new Promise((resolve) => {
      const check = setInterval(() => {
        if (stopping) {
          clearInterval(check);
          resolve();
        }
      }, 250);
    });
  } catch (e) {
    logLine("error", "ERROR: " + sanitizeText(e.message, 250));
    process.exitCode = 1;
  } finally {
    await tailnetHubHandle?.close().catch(() => {});
    tailnetHubHandle = null;
    await tailscaleNodeHandle?.close().catch(() => {});
    tailscaleNodeHandle = null;
    stopGateway();
  }
}

async function runCloudOrHybrid({ autoTailscale = false } = {}) {
  const isHybrid = opts.transport === "hybrid";
  logLine("info", `╔══════════════ PCC ${opts.command === "up" ? "UNIFIED UP" : isHybrid ? "HYBRID" : "REMOTE"} v${PKG_VERSION} ══════════════╗`);
  logLine(
    "info",
    "Transport: " +
      opts.transport.toUpperCase() +
      " | Engine: " +
      (turboEngine ? `TURBO (${hasRipgrep() ? "rg" : "native"})` : "GATEWAY") +
      " | Policy: " +
      (policy.readonly ? "READONLY" : "FULL") +
      " | DLP: " +
      (policy.dlp ? "ON" : "OFF") +
      (opts.bridgeTailnet ? " | Tailnet Bridge: ON" : "")
  );
  if (trace) logLine("warn", "TRACE mode can display private user content in this terminal; do not share these logs.");
  logLine("info", "╚═══════════════════════════════════════════════════════════╝");
  try {
    const existing = saved();
    const credentials = existing || (await pair());
    activeCreds = credentials;
    if (existing) logLine("info", "💾 Stored device pairing found");

    // Instant-ready: when Turbo Engine is active, warm up Desktop Commander asynchronously so
    // Cloud + Tailscale come online immediately in <1s!
    await startGateway({ background: Boolean(turboEngine) });

    let tsNode = null;
    if (isHybrid) {
      tsNode = await startTailscaleTransport({ optional: autoTailscale });
    }
    const hubHandle = await startOptionalEmbeddedHub();

    let retries = 0;
    while (!stopping) {
      const r = await connect(credentials, {
        tsNode,
        hubHandle,
        onHealthy: () => {
          retries = 0;
        }
      });
      if (r.unauthorized) {
        forget();
        logLine("error", "Credentials revoked; run again to pair.");
        break;
      }
      if (stopping) break;
      retries++;
      const baseMs = Math.min(30000, 1500 * 2 ** Math.min(5, retries));
      const jitterMs = Math.round(baseMs * (0.75 + Math.random() * 0.5));
      logLine("warn", "Reconnecting in " + (jitterMs / 1000).toFixed(1) + "s");
      await sleep(jitterMs);
    }
  } catch (e) {
    logLine("error", "ERROR: " + sanitizeText(e.message, 250));
    process.exitCode = 1;
  } finally {
    await tailnetHubHandle?.close().catch(() => {});
    tailnetHubHandle = null;
    await tailscaleNodeHandle?.close().catch(() => {});
    tailscaleNodeHandle = null;
    stopGateway();
  }
}

async function runHub() {
  logLine("info", `╔══════════════ PCC TAILNET MESH HUB v${PKG_VERSION} ══════════════╗`);
  logLine(
    "info",
    "Mode: " +
      (opts.exposeTailscale ? "TAILSCALE-EXPOSED HUB" : "LOCAL LOOPBACK MESH HUB") +
      " | Auto-Discovery: " +
      (opts.discoverTailscale ? "ON" : "OFF") +
      (opts.withLocal ? " | Local Engine: ON" : "")
  );
  logLine("info", "╚═══════════════════════════════════════════════════════════╝");

  try {
    let localDevice = null;
    if (opts.withLocal) {
      await startGateway({ background: Boolean(turboEngine) });
      localDevice = {
        id: "local:" + os.hostname().toLowerCase(),
        name: opts.deviceName,
        hostName: os.hostname(),
        platform: process.platform,
        arch: process.arch,
        mode: policy.readonly ? "READONLY" : "FULL",
        isGatewayHealthy: () => gatewayHealthy || Boolean(turboEngine),
        localBridge
      };
    }

    const handle = await startTailnetMeshHubServer({
      port: opts.hubPort,
      exposeTailscale: opts.exposeTailscale,
      preferDirect: opts.tsDirect,
      tsHttpsPort: opts.tsHttpsPort,
      tsDirectPort: opts.tsDirectPort,
      allowedUsers: opts.allowTsUsers,
      allowedTags: opts.allowTsTags,
      sharedToken: opts.sharedToken,
      hubOptions: {
        version: PKG_VERSION,
        statePath: hubStatePath,
        staticPeers: opts.staticPeers,
        localDevice,
        peerToken: opts.peerToken,
        tsHttpsPort: opts.tsHttpsPort,
        tsDirectPort: opts.tsDirectPort,
        preferDirect: opts.tsDirect,
        discoverTailscale: opts.discoverTailscale,
        includeSelfPeer: opts.includeSelf,
        peerTags: opts.peerTags,
        allowAllTailnetPeers: opts.allowAllTailnetPeers,
        defaultDevice: opts.defaultDevice
      }
    });
    tailnetHubHandle = handle;

    const devices = handle.hub.getDevicesList();
    const onlineCount = devices.filter((d) => d.online).length;
    logLine("info", `🕸️  Tailnet Mesh Hub listening (${handle.mode}): ${handle.endpointUrl}`);
    logLine("info", `📋 Admin Dashboard: ${handle.adminUrl}`);
    logLine("info", `🖥️  Discovered/Known Devices: ${onlineCount}/${devices.length} online`);
    for (const d of devices) {
      logLine("info", `    • ${d.name} (${d.transport}, ${d.online ? "ONLINE" : "offline"}, ${d.platform})`);
    }
    if (opts.json) {
      console.log(
        JSON.stringify({
          event: "tailnet_hub_ready",
          mode: handle.mode,
          endpointUrl: handle.endpointUrl,
          adminUrl: handle.adminUrl,
          onlineDevices: onlineCount,
          devices: devices.map((d) => ({
            id: d.id,
            name: d.name,
            transport: d.transport,
            online: d.online,
            platform: d.platform,
            readOnly: d.readOnly
          }))
        })
      );
    } else {
      console.log(`\nTAILNET MESH HUB READY: ${handle.endpointUrl}`);
      console.log("Configure your AI client with: private-desktop-mcp setup-client <client> --hub --dry-run");
      console.log("Ctrl+C to stop.\n");
    }

    await new Promise((resolve) => {
      const check = setInterval(() => {
        if (stopping) {
          clearInterval(check);
          resolve();
        }
      }, 250);
    });
  } catch (e) {
    logLine("error", "ERROR: " + sanitizeText(e.message, 250));
    process.exitCode = 1;
  } finally {
    await tailnetHubHandle?.close().catch(() => {});
    tailnetHubHandle = null;
    stopGateway();
  }
}

function stop() {
  if (stopping) return;
  stopping = true;
  logLine("info", "Disconnecting PCC...");
  try {
    socket?.close(1000, "Manual disconnect");
  } catch {}
  Promise.allSettled([tailscaleNodeHandle?.close(), tailnetHubHandle?.close()]).finally(() => {
    stopGateway();
    setTimeout(() => process.exit(0), 200).unref();
  });
}

process.on("SIGINT", stop);
process.on("SIGTERM", stop);

if (opts.command === "help") {
  console.log(
    `Private Desktop MCP v${PKG_VERSION} (bin: pcc | private-desktop-mcp)\n` +
      "Fastest start: run `pcc` (or `npx @juexibobi/private-desktop-mcp`) inside any folder!\n" +
      "Subcommands:\n" +
      "  up (default)                 ALL-IN-ONE instant daemon: Native Turbo Engine (<30ms) + Cloudflare Cloud (Gemini Web) + auto-Tailscale P2P\n" +
      "  connect                      Pair & connect to Cloudflare relay (or --tailscale / --hybrid)\n" +
      "  serve                        Serve this desktop over Tailscale P2P (add --cloud for hybrid cloud+Tailscale)\n" +
      "  hub                          Start multi-device Tailnet Mesh Hub (auto-discovers Tailscale nodes)\n" +
      "  bench [--json]               Run live local benchmark comparing Turbo Engine vs legacy HTTP hop\n" +
      "  status [--json]              Check local pairing, gateway port, and Tailscale state\n" +
      "  doctor [--json]              End-to-end preflight check (proxy, relay, Tailscale, Turbo, pairing, port)\n" +
      "  report [--json]              Generate sanitized JSON diagnostic bundle\n" +
      `  setup-client <client|all>    Configure MCP client (${SUPPORTED_CLIENTS.join(", ")})\n` +
      "  reset [--json]               Clear local device pairing credentials\n" +
      "Unified & Performance Options:\n" +
      "  --cloud                      Also connect to Cloudflare relay (for `serve --cloud`)\n" +
      "  --cloud-only                 Disable Tailscale node when running `up`\n" +
      "  --tailscale-only             Disable Cloudflare relay when running `up`\n" +
      "  --bridge-tailnet             Expose `turbo_tailnet_peers` & `turbo_tailnet_call` so Cloud AI can reach all Tailscale peers\n" +
      "  --with-hub                   Also start embedded local Tailnet Mesh Hub on `--hub-port` inside `up`/`serve`/`connect`\n" +
      "  --with-dc                    Also boot legacy @wonderwhy-er/desktop-commander gateway alongside Native Turbo Engine\n" +
      "  --no-turbo                   Disable Native Turbo Engine (legacy Desktop Commander gateway only)\n" +
      "Transport & Tailscale Options:\n" +
      "  --transport <mode>           cloudflare | tailscale | hybrid\n" +
      "  --tailscale                  Use Tailscale transport (for connect/doctor/setup-client)\n" +
      "  --hybrid                     Run BOTH Tailscale node AND Cloudflare relay simultaneously\n" +
      "  --hub                        Configure client for local Tailnet Mesh Hub (for setup-client)\n" +
      "  --hub-port <port>            Tailnet Mesh Hub local port (default: 8720, env: PCC_HUB_PORT)\n" +
      "  --expose-tailscale           Expose the Mesh Hub over Tailscale (for hub / setup-client --hub)\n" +
      "  --with-local                 Also register this computer inside `hub` as a local device\n" +
      "  --peer <[name=]url>          Add static peer node URL to `hub` (repeatable)\n" +
      "  --peer-tag <tag>             Also discover Tailscale peers with ACL tag (repeatable)\n" +
      "  --ts-https-port <port>       Tailscale Serve HTTPS port (default: 8443)\n" +
      "  --ts-port <port>             Direct Tailnet IP HTTP port (default: 8718)\n" +
      "  --ts-direct                  Bind directly to Tailnet IPv4 with WhoIs auth instead of `tailscale serve`\n" +
      "  --allow-ts-user <login>      Allowed Tailscale user login (defaults to local Tailscale owner)\n" +
      "  --allow-ts-tag <tag>         Allowed Tailscale caller ACL tag (repeatable)\n" +
      "  --token <secret>             Defense-in-depth Bearer token for Tailscale node/hub (sent only to tailnet/loopback relays)\n" +
      "  --relay-token <secret>       Bearer token for a relay outside the tailnet that requires one (env: PCC_RELAY_TOKEN)\n" +
      "  --peer-token <secret>        Bearer token sent by `hub` to `--token`-protected peers\n" +
      "  --default-device <name>      Default target device name/ID for `hub`\n" +
      "  --no-discover                Disable automatic Tailscale peer discovery in `hub`\n" +
      "General Options:\n" +
      "  --relay <url>                Custom Cloudflare Worker or Tailnet Hub URL (env: PCC_RELAY_URL)\n" +
      "  --port <port>                Local MCP gateway port (default: 8717, env: MCP_PORT)\n" +
      "  --name <name>                Device display name (default: hostname)\n" +
      "  --readonly                   Allow read-only tools only and hide mutating tools\n" +
      "  --allow-dir <dir>            Restrict file tool paths to allowed directories (repeatable)\n" +
      "  --allow-tools <csv>          Explicit allowlist of MCP tool names\n" +
      "  --deny-tools <csv>           Explicit denylist of MCP tool names\n" +
      "  --servers <file.json>        Aggregate additional local stdio MCP servers (env: PCC_MCP_CONFIG)\n" +
      "  --no-dlp                     Disable outbound secret redaction on responses (enabled by default)\n" +
      "  --no-open                    Do not auto-open browser during device pairing\n" +
      "  --dry-run                    Preview client config changes without writing to disk (for setup-client)\n" +
      "  --config <path>              Custom client config file path override (for setup-client)\n" +
      "  --json                       Emit machine-readable JSON output for agents\n" +
      "  --safe | --debug | --trace   Terminal logging verbosity (default: TRACE)\n" +
      `Default relay: ${DEFAULT_RELAY}\n` +
      `Approval page: ${opts.relay}/admin/devices\n` +
      "Ctrl+C to disconnect. No automatic startup."
  );
} else if (opts.command === "bench") {
  await runBench();
} else if (opts.command === "status") {
  const creds = saved();
  const tsSummary = summarizeTailscaleForDiagnostics(getTailscaleStatus());
  let localHttpStatus = null;
  try {
    localHttpStatus = (await fetch(localBaseUrl, { signal: AbortSignal.timeout(2000) })).status;
  } catch {
    localHttpStatus = null;
  }
  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          ok: true,
          version: PKG_VERSION,
          paired: Boolean(creds?.deviceId),
          deviceId: creds?.deviceId ? String(creds.deviceId).slice(0, 8) + "…" : null,
          relay: opts.relay,
          localPort: opts.port,
          localGatewayRunning: localHttpStatus !== null,
          localHttpStatus,
          turbo: { enabled: opts.turboEnabled, ripgrep: hasRipgrep() },
          tailscale: tsSummary,
          policy: { readonly: policy.readonly, dlp: policy.dlp }
        },
        null,
        2
      )
    );
  } else {
    console.log("Paired:", !!creds);
    console.log("Relay:", opts.relay);
    console.log("Turbo Engine:", opts.turboEnabled ? `enabled (${hasRipgrep() ? "ripgrep" : "native"})` : "disabled");
    console.log(
      "Tailscale:",
      tsSummary.running ? `running (${tsSummary.suggestedNodeUrl || tsSummary.self?.ipv4})` : tsSummary.backendState
    );
    if (localHttpStatus !== null) console.log("Local HTTP:", localHttpStatus);
    else console.log("Local MCP offline");
  }
} else if (opts.command === "doctor") {
  await runDoctor();
} else if (opts.command === "report") {
  runReport();
} else if (opts.command === "setup-client") {
  runSetupClient();
} else if (opts.command === "reset") {
  forget();
  if (opts.json) {
    console.log(JSON.stringify({ ok: true, cleared: true, configPath: config }, null, 2));
  } else {
    console.log("Local credentials cleared. Revoke old credentials in the admin page too.");
  }
} else if (opts.command === "up") {
  if (opts.transport === "tailscale") {
    await runServeOnly();
  } else {
    await runCloudOrHybrid({ autoTailscale: true });
  }
} else if (opts.command === "serve") {
  if (opts.transport === "hybrid") {
    await runCloudOrHybrid({ autoTailscale: false });
  } else {
    await runServeOnly();
  }
} else if (opts.command === "hub") {
  await runHub();
} else if (opts.command === "connect") {
  if (!["cloudflare", "tailscale", "hybrid"].includes(opts.transport)) {
    console.error(`Invalid --transport "${opts.transport}". Expected cloudflare, tailscale, or hybrid.`);
    process.exitCode = 2;
  } else if (opts.transport === "tailscale") {
    await runServeOnly();
  } else {
    await runCloudOrHybrid({ autoTailscale: false });
  }
} else {
  console.error("Unknown command. Use help");
  process.exitCode = 2;
}
