import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { WebSocketServer, WebSocket } from "ws";
import { Agent as UndiciDirectAgent } from "undici";
import {
  HUB_PROTOCOL_VERSION,
  SUPPORTED_PROTOCOL_VERSIONS,
  READONLY_UPSTREAM_TOOLS,
  isCallPermittedUnderReadOnlyLock,
  RELAY_META_TOOLS,
  RELAY_META_NAMES,
  RELAY_RESOURCES,
  RELAY_PROMPTS,
  RELAY_PROMPT_NAMES,
  constantTimeEqual,
  sanitizeLabel,
  sanitizeShort,
  sanitizeDeviceId,
  sanitizeContext,
  injectMetaToolsIntoBody,
  enrichInitializeBody,
  injectRelayResourcesIntoBody,
  injectRelayPromptsIntoBody,
  resolveDeviceFromList,
  buildEdgeInitializePayload,
  buildRelayPromptText,
  buildSelfHealingDeviceErrorPayload
} from "../core/mcp-hub.mjs";
import { isTailscaleIp, isTailscaleTarget } from "./proxy.mjs";
import { logLine } from "./logging.mjs";
import {
  DEFAULT_TAILSCALE_HTTPS_PORT,
  DEFAULT_TAILSCALE_DIRECT_PORT,
  authorizeTailscaleRequest,
  buildTailscaleNodeUrls,
  createWhoIsResolver,
  getTailscaleStatus,
  isLoopbackIp,
  spawnTailscaleServe,
  stripTrailingDot
} from "./tailscale.mjs";
import { readIncomingBody } from "./tailscale-node.mjs";

export const DEFAULT_HUB_PORT = 8720;
const DEFAULT_MAX_REQUEST_BYTES = 16 * 1024 * 1024;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 300000;
const DISCOVERY_DEBOUNCE_MS = 3000;
const PROBE_TIMEOUT_MS = 1800;
const PROBE_CONCURRENCY = 8;

let sharedDirectAgent = null;
function defaultMeshFetch(url, init = {}) {
  if (isTailscaleTarget(url) && !init.dispatcher) {
    if (!sharedDirectAgent) sharedDirectAgent = new UndiciDirectAgent({ keepAliveTimeout: 5000 });
    return fetch(url, { ...init, dispatcher: sharedDirectAgent });
  }
  return fetch(url, init);
}

const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const sha256Hex = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const randomHex = (n) => crypto.randomBytes(n).toString("hex");

export function parseStaticPeerSpec(rawSpec) {
  const raw = String(rawSpec || "").trim();
  if (!raw) return null;
  let explicitName = "";
  let rawUrl = raw;
  const eq = raw.indexOf("=");
  if (eq > 0 && !raw.slice(0, eq).includes("://")) {
    explicitName = raw.slice(0, eq).trim();
    rawUrl = raw.slice(eq + 1).trim();
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid peer URL "${rawSpec}"`);
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error(`Unsupported peer URL protocol "${parsed.protocol}" in "${rawSpec}"`);
  }
  const baseUrl = parsed.origin + parsed.pathname.replace(/\/mcp\/?$/i, "").replace(/\/+$/, "");
  const name = sanitizeLabel(explicitName || parsed.hostname.split(".")[0], "Peer", 40);
  const id = `peer:${sha256Hex(baseUrl).slice(0, 16)}`;
  return {
    id,
    name,
    hasExplicitName: Boolean(explicitName),
    baseUrl,
    mcpUrl: `${baseUrl}/mcp`,
    nodeInfoUrl: `${baseUrl}/pcc/node-info`,
    hostName: parsed.hostname,
    dnsName: parsed.hostname.endsWith(".ts.net") ? parsed.hostname : "",
    ipv4: isTailscaleIp(parsed.hostname) ? parsed.hostname : "",
    transport: parsed.protocol === "https:" ? "tailscale-https" : isTailscaleIp(parsed.hostname) ? "tailscale-direct" : "static-http"
  };
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.writableEnded) return;
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    ...extraHeaders
  });
  res.end(JSON.stringify(payload));
}

function sendHtml(res, status, markup) {
  if (res.writableEnded) return;
  res.writeHead(status, {
    "content-type": "text/html;charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none';style-src 'unsafe-inline';form-action 'self';frame-ancestors 'none'"
  });
  res.end(markup);
}

function jsonRpcPayload(id, payload, isError = false) {
  return {
    jsonrpc: "2.0",
    id: id ?? null,
    result: {
      content: [{ type: "text", text: typeof payload === "string" ? payload : JSON.stringify(payload, null, 2) }],
      ...(typeof payload === "object" && payload !== null ? { structuredContent: payload } : {}),
      isError
    }
  };
}

function isAllowedLocalhostHeader(hostHeader, port) {
  const host = String(hostHeader || "").trim().toLowerCase();
  if (!host) return false;
  const p = String(port);
  return host === `127.0.0.1:${p}` || host === `localhost:${p}` || host === `[::1]:${p}`;
}

async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let next = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const idx = next++;
      results[idx] = await worker(items[idx], idx);
    }
  });
  await Promise.all(runners);
  return results;
}

/**
 * Multi-device Tailnet Mesh Hub.
 * Unifies:
 * - Zero-pairing Tailscale peer auto-discovery (`private-desktop-mcp serve` nodes)
 * - Explicit static peer URLs (`--peer`)
 * - Optional in-process local gateway (`--with-local`)
 * - Optional paired WebSocket relay devices (`connect --relay <hub-url>`)
 */
export class TailnetMeshHub {
  constructor({
    version = "0.8.0",
    statePath = "",
    staticPeers = [],
    localDevice = null,
    peerToken = "",
    tsHttpsPort = DEFAULT_TAILSCALE_HTTPS_PORT,
    tsDirectPort = DEFAULT_TAILSCALE_DIRECT_PORT,
    preferDirect = false,
    discoverTailscale = true,
    includeSelfPeer = false,
    peerTags = [],
    allowAllTailnetPeers = false,
    defaultDevice = "",
    getTailscaleStatusFn = getTailscaleStatus,
    fetcher = defaultMeshFetch,
    upstreamTimeoutMs = DEFAULT_UPSTREAM_TIMEOUT_MS,
    probeTimeoutMs = PROBE_TIMEOUT_MS,
    log = logLine
  } = {}) {
    this.version = version;
    this.statePath = statePath;
    this.peerToken = String(peerToken || "");
    this.tsHttpsPort = Number(tsHttpsPort) || DEFAULT_TAILSCALE_HTTPS_PORT;
    this.tsDirectPort = Number(tsDirectPort) || DEFAULT_TAILSCALE_DIRECT_PORT;
    this.preferDirect = Boolean(preferDirect);
    this.discoverTailscale = Boolean(discoverTailscale);
    this.includeSelfPeer = Boolean(includeSelfPeer);
    this.peerTags = new Set(
      (peerTags || [])
        .map((t) => {
          const s = String(t || "").trim().toLowerCase();
          return s ? (s.startsWith("tag:") ? s : `tag:${s}`) : "";
        })
        .filter(Boolean)
    );
    this.allowAllTailnetPeers = Boolean(allowAllTailnetPeers);
    this.defaultDevice = String(defaultDevice || "").trim();
    this.getTailscaleStatusFn = getTailscaleStatusFn;
    this.fetcher = fetcher;
    this.upstreamTimeoutMs = upstreamTimeoutMs;
    this.probeTimeoutMs = probeTimeoutMs;
    this.log = log;

    this.localDevice = localDevice; // { id, name, platform, arch, mode, isGatewayHealthy, localBridge }
    this.staticPeers = (staticPeers || []).map((p) => (typeof p === "string" ? parseStaticPeerSpec(p) : p)).filter(Boolean);

    // Persisted / runtime state
    this.selectedDeviceId = "";
    this.policyOverrides = new Map(); // deviceId -> { readOnly?: boolean, name?: string }
    this.pairedDevices = new Map(); // deviceId -> { id, name, hash, approvedAt, readOnly, platform, arch, cliVersion, clientMode, lastSeen }
    this.pendingPairs = new Map(); // pairId -> { id, proof, code, name, expires, approved, deviceId, token }
    this.wsConnections = new Map(); // deviceId -> { ws, meta }
    this.wsInflight = new Map(); // reqId -> { ws, resolve }
    this.wsPings = new Map(); // pingId -> { ws, resolve }

    // Live discovered HTTP mesh devices & per-device upstream MCP sessions
    this.discoveredDevices = new Map(); // deviceId -> device record with endpointBase/mcpUrl/nodeInfoUrl
    this.upstreamSessions = new Map(); // deviceId -> { sessionId, protocolVersion }
    this.toolManifests = new Map(); // deviceId -> { tools, expiresAt }
    this.deviceContexts = new Map(); // deviceId -> sanitized machine context
    this.lastDiscoveryAt = 0;
    this.discoveryPromise = null;
    this.lastTailscaleStatus = null;
    this.audits = [];

    this.loadState();
  }

  loadState() {
    if (!this.statePath) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.statePath, "utf8"));
      if (typeof raw.selectedDeviceId === "string") this.selectedDeviceId = raw.selectedDeviceId;
      if (raw.policyOverrides && typeof raw.policyOverrides === "object") {
        for (const [id, ov] of Object.entries(raw.policyOverrides)) {
          if (ov && typeof ov === "object") this.policyOverrides.set(id, { ...ov });
        }
      }
      if (raw.pairedDevices && typeof raw.pairedDevices === "object") {
        for (const [id, dev] of Object.entries(raw.pairedDevices)) {
          if (dev && typeof dev === "object" && dev.id && dev.hash) {
            this.pairedDevices.set(id, dev);
          }
        }
      }
    } catch {
      // First run or unreadable state: start clean
    }
  }

  saveState() {
    if (!this.statePath) return;
    try {
      fs.mkdirSync(path.dirname(this.statePath), { recursive: true, mode: 0o700 });
      const payload = {
        selectedDeviceId: this.selectedDeviceId,
        policyOverrides: Object.fromEntries(this.policyOverrides),
        pairedDevices: Object.fromEntries(this.pairedDevices)
      };
      fs.writeFileSync(this.statePath, JSON.stringify(payload, null, 2), { mode: 0o600 });
    } catch (err) {
      this.log("warn", "Failed to save hub state: " + (err?.message || err));
    }
  }

  recordAudit({
    actor = "",
    deviceId = "",
    deviceName = "",
    mcpMethod = "",
    mcpName = "",
    status = 200,
    durationMs = 0,
    ok = true,
    error = ""
  }) {
    this.audits.unshift({
      ts: new Date().toISOString(),
      actor: String(actor || "local-owner").slice(0, 120),
      deviceId: String(deviceId || "").slice(0, 64),
      deviceName: String(deviceName || "").slice(0, 64),
      mcpMethod: String(mcpMethod || "").slice(0, 80),
      mcpName: String(mcpName || "").slice(0, 80),
      status: Number(status) || 0,
      durationMs: Math.max(0, Math.round(Number(durationMs) || 0)),
      ok: Boolean(ok),
      error: String(error || "").slice(0, 180)
    });
    if (this.audits.length > 500) this.audits.length = 500;
  }

  listAudit(limit = 20) {
    const n = Math.min(50, Math.max(1, Number(limit) || 20));
    return this.audits.slice(0, n);
  }

  peerAuthHeaders() {
    const h = { accept: "application/json" };
    if (this.peerToken) h.authorization = `Bearer ${this.peerToken}`;
    return h;
  }

  async probeNodeInfo(baseUrl, transportLabel) {
    const started = Date.now();
    const url = `${baseUrl.replace(/\/+$/, "")}/pcc/node-info`;
    try {
      const res = await this.fetcher(url, {
        method: "GET",
        headers: this.peerAuthHeaders(),
        signal: AbortSignal.timeout(this.probeTimeoutMs)
      });
      if (!res.ok) return { ok: false, status: res.status, rttMs: Date.now() - started };
      const body = await res.json();
      if (!body || body.ok !== true || body.kind !== "private-desktop-mcp-node") {
        return { ok: false, status: res.status, rttMs: Date.now() - started };
      }
      return {
        ok: true,
        rttMs: Date.now() - started,
        transport: transportLabel,
        baseUrl: baseUrl.replace(/\/+$/, ""),
        mcpUrl: `${baseUrl.replace(/\/+$/, "")}/mcp`,
        info: body
      };
    } catch (e) {
      return { ok: false, error: e?.message || "Probe failed", rttMs: Date.now() - started };
    }
  }

  async probeTailscalePeer(peer) {
    const candidates = [];
    const dnsName = stripTrailingDot(peer.dnsName || "");
    const ipv4 = String(peer.ipv4 || "").trim();

    if (!this.preferDirect && dnsName) {
      const httpsBase = `https://${dnsName}${this.tsHttpsPort === 443 ? "" : `:${this.tsHttpsPort}`}`;
      candidates.push({ baseUrl: httpsBase, transport: "tailscale-https" });
    }
    if (ipv4 && isTailscaleIp(ipv4)) {
      candidates.push({ baseUrl: `http://${ipv4}:${this.tsDirectPort}`, transport: "tailscale-direct" });
    }
    if (this.preferDirect && dnsName) {
      const httpsBase = `https://${dnsName}${this.tsHttpsPort === 443 ? "" : `:${this.tsHttpsPort}`}`;
      candidates.push({ baseUrl: httpsBase, transport: "tailscale-https" });
    }

    for (const c of candidates) {
      const probe = await this.probeNodeInfo(c.baseUrl, c.transport);
      if (probe.ok) return { peer, probe };
    }
    return null;
  }

  isPeerEligibleForDiscovery(peer) {
    if (!peer || !peer.online) return false;
    if (this.allowAllTailnetPeers) return true;
    if (peer.isSameUser) return true;
    if (this.peerTags.size > 0 && Array.isArray(peer.tags)) {
      return peer.tags.some((t) => this.peerTags.has(String(t).toLowerCase()));
    }
    return false;
  }

  async refreshDiscovery({ force = false } = {}) {
    const now = Date.now();
    if (!force && now - this.lastDiscoveryAt < DISCOVERY_DEBOUNCE_MS) {
      return;
    }
    if (this.discoveryPromise) {
      return this.discoveryPromise;
    }

    this.discoveryPromise = (async () => {
      const nextDiscovered = new Map();

      // 1. Auto-discover Tailscale peers running `private-desktop-mcp serve`
      if (this.discoverTailscale) {
        try {
          const tsStatus = this.getTailscaleStatusFn();
          this.lastTailscaleStatus = tsStatus;
          if (tsStatus?.running) {
            const candidates = (tsStatus.peers || []).filter((p) => this.isPeerEligibleForDiscovery(p));
            if (this.includeSelfPeer && tsStatus.self) {
              candidates.unshift({ ...tsStatus.self, online: true, isSameUser: true });
            }
            const results = await runWithConcurrency(candidates, PROBE_CONCURRENCY, (peer) => this.probeTailscalePeer(peer));
            for (const hit of results) {
              if (!hit) continue;
              const { peer, probe } = hit;
              const info = probe.info;
              const id = sanitizeDeviceId(info.nodeId || `ts:${peer.id || peer.dnsName || peer.ipv4}`, 64);
              nextDiscovered.set(id, {
                id,
                name: sanitizeLabel(info.name || peer.hostName, "TailscalePC", 40),
                hostName: peer.hostName || info.tailscale?.hostName || "",
                dnsName: peer.dnsName || info.tailscale?.dnsName || "",
                ipv4: peer.ipv4 || info.tailscale?.ipv4 || "",
                platform: sanitizeShort(info.platform || peer.os || "unknown", 24),
                arch: sanitizeShort(info.arch || "", 16),
                cliVersion: sanitizeShort(info.cliVersion || "", 24),
                clientMode: sanitizeShort(info.mode || "FULL", 24),
                gatewayReady: Boolean(info.gatewayReady),
                uptimeMs: Number(info.uptimeMs) || 0,
                transport: probe.transport,
                endpointBase: probe.baseUrl,
                mcpUrl: probe.mcpUrl,
                online: true,
                lastSeen: new Date().toISOString(),
                ...(sanitizeContext(info.context) ? { context: sanitizeContext(info.context) } : {}),
                source: "tailscale-discovery"
              });
            }
          }
        } catch (err) {
          this.log("warn", "Tailscale peer discovery error: " + (err?.message || err));
        }
      }

      // 2. Probe explicit static peers (`--peer`)
      if (this.staticPeers.length > 0) {
        const staticResults = await runWithConcurrency(this.staticPeers, PROBE_CONCURRENCY, async (spec) => {
          const probe = await this.probeNodeInfo(spec.baseUrl, spec.transport);
          return { spec, probe };
        });
        for (const { spec, probe } of staticResults) {
          if (probe.ok) {
            const info = probe.info;
            const id = sanitizeDeviceId(info.nodeId || spec.id, 64);
            nextDiscovered.set(id, {
              id,
              name: sanitizeLabel(spec.hasExplicitName ? spec.name : info.name || spec.name, "Peer", 40),
              hostName: spec.hostName,
              dnsName: spec.dnsName || info.tailscale?.dnsName || "",
              ipv4: spec.ipv4 || info.tailscale?.ipv4 || "",
              platform: sanitizeShort(info.platform || "unknown", 24),
              arch: sanitizeShort(info.arch || "", 16),
              cliVersion: sanitizeShort(info.cliVersion || "", 24),
              clientMode: sanitizeShort(info.mode || "FULL", 24),
              gatewayReady: Boolean(info.gatewayReady),
              uptimeMs: Number(info.uptimeMs) || 0,
              transport: spec.transport,
              endpointBase: spec.baseUrl,
              mcpUrl: spec.mcpUrl,
              online: true,
              lastSeen: new Date().toISOString(),
              ...(sanitizeContext(info.context) ? { context: sanitizeContext(info.context) } : {}),
              source: "static-peer"
            });
          } else {
            // Keep static peer visible as offline so users/agents can diagnose it
            nextDiscovered.set(spec.id, {
              id: spec.id,
              name: spec.name,
              hostName: spec.hostName,
              dnsName: spec.dnsName,
              ipv4: spec.ipv4,
              platform: "unknown",
              arch: "",
              cliVersion: "",
              clientMode: "FULL",
              gatewayReady: false,
              uptimeMs: 0,
              transport: spec.transport,
              endpointBase: spec.baseUrl,
              mcpUrl: spec.mcpUrl,
              online: false,
              lastSeen: null,
              source: "static-peer"
            });
          }
        }
      }

      // Preserve previously discovered devices that went offline temporarily so agents see them as offline
      for (const [id, prev] of this.discoveredDevices) {
        if (!nextDiscovered.has(id) && prev.source === "tailscale-discovery") {
          nextDiscovered.set(id, { ...prev, online: false, gatewayReady: false });
        }
      }

      this.discoveredDevices = nextDiscovered;
      this.lastDiscoveryAt = Date.now();
    })();

    try {
      await this.discoveryPromise;
    } finally {
      this.discoveryPromise = null;
    }
  }

  getDevicesList() {
    const out = [];
    const seen = new Set();

    const applyOverlay = (dev) => {
      const ov = this.policyOverrides.get(dev.id) || {};
      return {
        ...dev,
        name: ov.name || dev.name,
        readOnly: ov.readOnly !== undefined ? Boolean(ov.readOnly) : Boolean(dev.readOnly),
        selected: this.selectedDeviceId === dev.id
      };
    };

    // 1. Optional in-process local device
    if (this.localDevice) {
      const id = this.localDevice.id || "local";
      seen.add(id);
      out.push(
        applyOverlay({
          id,
          name: this.localDevice.name || "Local",
          hostName: this.localDevice.hostName || "",
          dnsName: this.localDevice.dnsName || "",
          ipv4: this.localDevice.ipv4 || "127.0.0.1",
          platform: this.localDevice.platform || process.platform,
          arch: this.localDevice.arch || process.arch,
          cliVersion: this.version,
          clientMode: this.localDevice.mode || "FULL",
          readOnly: false,
          transport: "local",
          online: Boolean(this.localDevice.isGatewayHealthy?.()),
          lastSeen: new Date().toISOString(),
          source: "local"
        })
      );
    }

    // 2. Tailscale-discovered and static HTTP mesh peers
    for (const dev of this.discoveredDevices.values()) {
      if (seen.has(dev.id)) continue;
      seen.add(dev.id);
      out.push(applyOverlay({ ...dev, readOnly: false }));
    }

    // 3. Push-connected WebSocket devices (self-hosted relay)
    for (const d of this.pairedDevices.values()) {
      if (seen.has(d.id)) continue;
      seen.add(d.id);
      const conn = this.wsConnections.get(d.id);
      const online = Boolean(conn && conn.ws.readyState === WebSocket.OPEN);
      const context = online ? this.deviceContexts.get(d.id) || null : null;
      out.push(
        applyOverlay({
          id: d.id,
          name: d.name,
          approvedAt: d.approvedAt,
          lastSeen: online ? new Date().toISOString() : d.lastSeen || d.approvedAt,
          platform: conn?.meta?.platform || d.platform || "unknown",
          arch: conn?.meta?.arch || d.arch || "",
          cliVersion: conn?.meta?.cliVersion || d.cliVersion || "",
          clientMode: conn?.meta?.clientMode || d.clientMode || "FULL",
          readOnly: Boolean(d.readOnly),
          transport: "relay-ws",
          online,
          ...(context ? { context } : {}),
          source: "ws-relay"
        })
      );
    }

    // Apply defaultDevice automatically if none selected yet
    if (!this.selectedDeviceId && this.defaultDevice) {
      const resolved = resolveDeviceFromList(out, this.defaultDevice);
      if (resolved.device) {
        this.selectedDeviceId = resolved.device.id;
        for (const item of out) item.selected = item.id === this.selectedDeviceId;
      }
    }

    return out;
  }

  async ensureUpstreamSession(device, requestedProtocolVersion = SUPPORTED_PROTOCOL_VERSIONS[0], signal = null) {
    const existing = this.upstreamSessions.get(device.id);
    if (existing?.sessionId) return existing;

    const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requestedProtocolVersion)
      ? requestedProtocolVersion
      : SUPPORTED_PROTOCOL_VERSIONS[0];

    const headers = {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...this.peerAuthHeaders()
    };

    const initRes = await this.fetcher(device.mcpUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: `hub-init-${crypto.randomUUID()}`,
        method: "initialize",
        params: {
          protocolVersion,
          capabilities: {},
          clientInfo: { name: "private-desktop-mcp-tailscale-hub", version: this.version }
        }
      }),
      signal: signal || AbortSignal.timeout(15000)
    });

    if (!initRes.ok) {
      return { sessionId: "", protocolVersion };
    }
    const sessionId = initRes.headers.get("mcp-session-id") || "";
    const negotiated = initRes.headers.get("mcp-protocol-version") || protocolVersion;
    try {
      await initRes.text();
    } catch {}

    if (sessionId) {
      // Complete MCP handshake with notifications/initialized
      try {
        await this.fetcher(device.mcpUrl, {
          method: "POST",
          headers: {
            ...headers,
            "mcp-session-id": sessionId,
            "mcp-protocol-version": negotiated
          },
          body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
          signal: AbortSignal.timeout(5000)
        });
      } catch {}
    }

    const session = { sessionId, protocolVersion: negotiated };
    if (sessionId) this.upstreamSessions.set(device.id, session);
    return session;
  }

  async forwardToHttpPeer(device, { method, headers, body, mcpMethod, signal }) {
    const sendOnce = async (sessionId, protocolVersion) => {
      const outHeaders = {
        accept: headers["accept"] || "application/json, text/event-stream",
        ...this.peerAuthHeaders()
      };
      if (headers["content-type"]) outHeaders["content-type"] = headers["content-type"];
      else if (method === "POST") outHeaders["content-type"] = "application/json";
      if (sessionId) outHeaders["mcp-session-id"] = sessionId;
      if (protocolVersion || headers["mcp-protocol-version"]) {
        outHeaders["mcp-protocol-version"] = protocolVersion || headers["mcp-protocol-version"];
      }
      if (headers["last-event-id"]) outHeaders["last-event-id"] = headers["last-event-id"];

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(new Error("Upstream peer timeout")), this.upstreamTimeoutMs);
      const onAbort = () => controller.abort(new Error("Client aborted"));
      if (signal) {
        if (signal.aborted) {
          clearTimeout(timer);
          onAbort();
        } else {
          signal.addEventListener("abort", onAbort, { once: true });
        }
      }

      try {
        const fetchOpts = { method, headers: outHeaders, signal: controller.signal };
        if (method !== "DELETE" && method !== "GET" && method !== "HEAD") {
          fetchOpts.body = body;
        }
        const r = await this.fetcher(device.mcpUrl, fetchOpts);
        const text = [202, 204].includes(r.status) ? "" : await r.text();
        const resHeaders = {};
        for (const k of ["content-type", "mcp-session-id", "mcp-protocol-version"]) {
          if (r.headers.has(k)) resHeaders[k] = r.headers.get(k);
        }
        return { status: r.status, headers: resHeaders, body: text };
      } catch (err) {
        const aborted = controller.signal.aborted;
        const reason = controller.signal.reason?.message || err?.message || "Peer unreachable";
        return {
          status: aborted && /client/i.test(reason) ? 499 : 502,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ error: "Tailscale peer error", message: String(reason).slice(0, 180) })
        };
      } finally {
        clearTimeout(timer);
        if (signal) {
          try {
            signal.removeEventListener("abort", onAbort);
          } catch {}
        }
      }
    };

    if (mcpMethod === "initialize") {
      // Fresh initialize: send directly and capture any new session ID
      const res = await sendOnce("", headers["mcp-protocol-version"] || "");
      if (res.headers["mcp-session-id"]) {
        this.upstreamSessions.set(device.id, {
          sessionId: res.headers["mcp-session-id"],
          protocolVersion: res.headers["mcp-protocol-version"] || SUPPORTED_PROTOCOL_VERSIONS[0]
        });
      }
      return res;
    }

    if (method === "DELETE") {
      const existing = this.upstreamSessions.get(device.id);
      this.upstreamSessions.delete(device.id);
      if (!existing?.sessionId) return { status: 204, headers: {}, body: "" };
      return sendOnce(existing.sessionId, existing.protocolVersion);
    }

    // For normal MCP calls (tools/list, tools/call, etc.), ensure peer has an initialized session
    const session = await this.ensureUpstreamSession(device, headers["mcp-protocol-version"], signal);
    let res = await sendOnce(session.sessionId, session.protocolVersion);

    // Auto-recover if peer gateway restarted and rejected the cached session ID
    if ((res.status === 400 || res.status === 404) && session.sessionId) {
      this.upstreamSessions.delete(device.id);
      const refreshed = await this.ensureUpstreamSession(device, headers["mcp-protocol-version"], signal);
      if (refreshed.sessionId) {
        res = await sendOnce(refreshed.sessionId, refreshed.protocolVersion);
      }
    } else if (res.status === 502) {
      this.upstreamSessions.delete(device.id);
    }
    return res;
  }

  async forwardToWsDevice(deviceId, { method, headers, body, signal }) {
    const conn = this.wsConnections.get(deviceId);
    if (!conn || conn.ws.readyState !== WebSocket.OPEN) {
      return { status: 503, headers: { "content-type": "application/json" }, body: '{"error":"Device offline"}' };
    }
    const ws = conn.ws;
    const reqId = crypto.randomUUID();
    const cleanHeaders = {};
    for (const k of ["accept", "content-type", "mcp-session-id", "mcp-protocol-version", "last-event-id", "mcp-method", "mcp-name"]) {
      if (headers[k]) cleanHeaders[k] = headers[k];
    }

    return new Promise((resolve) => {
      const cleanup = () => {
        clearTimeout(timer);
        this.wsInflight.delete(reqId);
        if (signal) {
          try {
            signal.removeEventListener("abort", onAbort);
          } catch {}
        }
      };
      const timer = setTimeout(() => {
        cleanup();
        try {
          ws.send(JSON.stringify({ kind: "cancel", id: reqId }));
        } catch {}
        resolve({ status: 504, headers: { "content-type": "application/json" }, body: '{"error":"Timeout"}' });
      }, this.upstreamTimeoutMs);
      const onAbort = () => {
        cleanup();
        try {
          ws.send(JSON.stringify({ kind: "cancel", id: reqId }));
        } catch {}
        resolve({ status: 499, headers: { "content-type": "application/json" }, body: '{"error":"Client aborted"}' });
      };
      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }

      this.wsInflight.set(reqId, {
        ws,
        resolve: (v) => {
          cleanup();
          resolve(v);
        }
      });

      try {
        ws.send(JSON.stringify({ kind: "request", id: reqId, method, headers: cleanHeaders, body }));
      } catch {
        cleanup();
        resolve({ status: 503, headers: { "content-type": "application/json" }, body: '{"error":"Disconnected"}' });
      }
    });
  }

  async pingDevice(device) {
    const started = Date.now();
    if (device.source === "local" && this.localDevice) {
      const ready = Boolean(this.localDevice.isGatewayHealthy?.());
      return {
        ok: ready,
        deviceId: device.id,
        transport: "local",
        rttMs: Date.now() - started,
        gatewayReady: ready,
        mode: this.localDevice.mode || "FULL",
        cliVersion: this.version
      };
    }

    if (device.endpointBase) {
      const probe = await this.probeNodeInfo(device.endpointBase, device.transport);
      if (!probe.ok) {
        return {
          ok: false,
          deviceId: device.id,
          transport: device.transport,
          rttMs: probe.rttMs,
          error: probe.error || `HTTP ${probe.status || 0}`
        };
      }
      return {
        ok: true,
        deviceId: device.id,
        transport: device.transport,
        rttMs: probe.rttMs,
        gatewayReady: Boolean(probe.info.gatewayReady),
        uptimeMs: probe.info.uptimeMs || 0,
        mode: probe.info.mode || "FULL",
        cliVersion: probe.info.cliVersion || ""
      };
    }

    const conn = this.wsConnections.get(device.id);
    if (!conn || conn.ws.readyState !== WebSocket.OPEN) {
      return { ok: false, deviceId: device.id, transport: "relay-ws", error: "Device offline", rttMs: 0 };
    }
    const pingId = crypto.randomUUID();
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.wsPings.delete(pingId);
        resolve({ ok: false, deviceId: device.id, transport: "relay-ws", error: "Ping timed out", rttMs: Date.now() - started });
      }, 8000);
      this.wsPings.set(pingId, {
        ws: conn.ws,
        resolve: (payload) => {
          clearTimeout(timer);
          resolve({ ok: true, deviceId: device.id, transport: "relay-ws", rttMs: Date.now() - started, ...payload });
        }
      });
      try {
        conn.ws.send(JSON.stringify({ kind: "ping", id: pingId }));
      } catch {
        clearTimeout(timer);
        this.wsPings.delete(pingId);
        resolve({ ok: false, deviceId: device.id, transport: "relay-ws", error: "WebSocket send failed", rttMs: Date.now() - started });
      }
    });
  }

  async handleMetaToolCall(rpc, actor, signal = null) {
    const started = Date.now();
    const name = rpc.params?.name;
    const args = rpc.params?.arguments && typeof rpc.params.arguments === "object" ? rpc.params.arguments : {};

    if (name === "relay_list_devices") {
      await this.refreshDiscovery({ force: true });
      const devices = this.getDevicesList();
      const onlineCount = devices.filter((d) => d.online).length;
      const selected = devices.find((d) => d.selected)?.id || null;
      this.recordAudit({ actor, mcpMethod: "tools/call", mcpName: name, status: 200, durationMs: Date.now() - started, ok: true });
      return jsonRpcPayload(rpc.id, {
        hubMode: "tailscale-mesh",
        workerVersion: this.version,
        onlineCount,
        selectedDeviceId: selected,
        devices
      });
    }

    if (name === "relay_select_device") {
      await this.refreshDiscovery();
      const devices = this.getDevicesList();
      const query = args.device_id || args.device_name || "";
      const resolved = resolveDeviceFromList(devices, query);
      if (resolved.error) {
        this.recordAudit({ actor, mcpMethod: "tools/call", mcpName: name, status: resolved.status, durationMs: Date.now() - started, ok: false, error: resolved.error });
        return jsonRpcPayload(rpc.id, { error: resolved.error }, true);
      }
      this.selectedDeviceId = resolved.device.id;
      this.saveState();
      this.recordAudit({
        actor,
        deviceId: resolved.device.id,
        deviceName: resolved.device.name,
        mcpMethod: "tools/call",
        mcpName: name,
        status: 200,
        durationMs: Date.now() - started,
        ok: true
      });
      return jsonRpcPayload(rpc.id, {
        selected: resolved.device.id,
        name: resolved.device.name,
        transport: resolved.device.transport,
        online: resolved.device.online,
        readOnly: resolved.device.readOnly
      });
    }

    if (name === "relay_ping_device") {
      await this.refreshDiscovery();
      const devices = this.getDevicesList();
      let target = null;
      if (args.device_id || args.device_name) {
        const resolved = resolveDeviceFromList(devices, args.device_id || args.device_name);
        if (resolved.error) return jsonRpcPayload(rpc.id, { error: resolved.error }, true);
        target = resolved.device;
      } else {
        const online = devices.filter((d) => d.online);
        target = devices.find((d) => d.id === this.selectedDeviceId) || (online.length === 1 ? online[0] : null);
      }
      if (!target || !target.online) {
        return jsonRpcPayload(rpc.id, { ok: false, error: "Target device is offline or unselected" }, true);
      }
      const pingRes = await this.pingDevice(target);
      this.recordAudit({
        actor,
        deviceId: target.id,
        deviceName: target.name,
        mcpMethod: "tools/call",
        mcpName: name,
        status: pingRes.ok ? 200 : 504,
        durationMs: Date.now() - started,
        ok: pingRes.ok,
        error: pingRes.error || ""
      });
      return jsonRpcPayload(rpc.id, pingRes, !pingRes.ok);
    }

    if (name === "relay_set_device_policy") {
      await this.refreshDiscovery();
      const devices = this.getDevicesList();
      const query = args.device_id || args.device_name || this.selectedDeviceId || "";
      const resolved = resolveDeviceFromList(devices, query);
      if (resolved.error) {
        this.recordAudit({ actor, mcpMethod: "tools/call", mcpName: name, status: resolved.status, durationMs: Date.now() - started, ok: false, error: resolved.error });
        return jsonRpcPayload(rpc.id, { error: resolved.error }, true);
      }
      const id = resolved.device.id;
      const existing = this.policyOverrides.get(id) || {};
      const nextOverride = { ...existing };
      if (typeof args.read_only === "boolean") nextOverride.readOnly = args.read_only;
      if (typeof args.new_name === "string" && args.new_name.trim()) {
        nextOverride.name = sanitizeLabel(args.new_name, resolved.device.name, 40);
      }
      this.policyOverrides.set(id, nextOverride);
      if (this.pairedDevices.has(id)) {
        const stored = this.pairedDevices.get(id);
        this.pairedDevices.set(id, {
          ...stored,
          ...(nextOverride.readOnly !== undefined ? { readOnly: nextOverride.readOnly } : {}),
          ...(nextOverride.name ? { name: nextOverride.name } : {})
        });
      }
      this.saveState();
      const updatedName = nextOverride.name || resolved.device.name;
      const updatedReadOnly = nextOverride.readOnly !== undefined ? Boolean(nextOverride.readOnly) : Boolean(resolved.device.readOnly);
      this.recordAudit({
        actor,
        deviceId: id,
        deviceName: updatedName,
        mcpMethod: "tools/call",
        mcpName: name,
        status: 200,
        durationMs: Date.now() - started,
        ok: true
      });
      return jsonRpcPayload(rpc.id, {
        deviceId: id,
        name: updatedName,
        readOnly: updatedReadOnly,
        online: resolved.device.online
      });
    }

    if (name === "relay_recent_activity") {
      const entries = this.listAudit(args.limit ?? 20);
      this.recordAudit({ actor, mcpMethod: "tools/call", mcpName: name, status: 200, durationMs: Date.now() - started, ok: true });
      return jsonRpcPayload(rpc.id, { count: entries.length, entries });
    }

    if (name === "relay_batch") {
      const calls = Array.isArray(args.calls) ? args.calls : [];
      if (calls.length === 0 || calls.length > 20) {
        return jsonRpcPayload(rpc.id, { error: "relay_batch requires 1 to 20 calls" }, true);
      }
      const results = await Promise.all(
        calls.map(async (sub, index) => {
          const subStart = Date.now();
          const subTool = String(sub?.tool || "").trim();
          const subDevice = typeof sub?.device === "string" ? sub.device.trim() : "";
          const subArgs = sub?.arguments && typeof sub.arguments === "object" ? { ...sub.arguments } : {};
          if (!subTool || subTool === "relay_batch") {
            return { index, tool: subTool, device: subDevice || null, ok: false, error: "Invalid or nested relay_batch tool", elapsedMs: Date.now() - subStart };
          }
          if (subDevice && !Object.hasOwn(subArgs, "_device")) subArgs._device = subDevice;
          try {
            const subRes = await this.handleMcpRequest({
              method: "POST",
              headers: { "content-type": "application/json", accept: "application/json" },
              body: JSON.stringify({
                jsonrpc: "2.0",
                id: `hub-batch-${index}-${crypto.randomUUID()}`,
                method: "tools/call",
                params: { name: subTool, arguments: subArgs }
              }),
              actor,
              signal
            });
            let parsed = null;
            try {
              parsed = JSON.parse(subRes.body || "{}");
            } catch {}
            const isErr = (subRes.status || 500) >= 400 || Boolean(parsed?.error) || Boolean(parsed?.result?.isError);
            return {
              index,
              tool: subTool,
              device: subDevice || null,
              ok: !isErr,
              status: subRes.status || 200,
              elapsedMs: Date.now() - subStart,
              ...(parsed?.result?.structuredContent !== undefined
                ? { structuredContent: parsed.result.structuredContent }
                : { text: parsed?.result?.content?.[0]?.text || parsed?.error?.message || String(subRes.body || "").slice(0, 4000) })
            };
          } catch (err) {
            return { index, tool: subTool, device: subDevice || null, ok: false, error: String(err?.message || err), elapsedMs: Date.now() - subStart };
          }
        })
      );
      const okCount = results.filter((r) => r.ok).length;
      this.recordAudit({
        actor,
        mcpMethod: "tools/call",
        mcpName: name,
        status: 200,
        durationMs: Date.now() - started,
        ok: okCount > 0 || results.length === 0
      });
      return jsonRpcPayload(
        rpc.id,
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

    return jsonRpcPayload(rpc.id, { error: "Unknown relay tool" }, true);
  }

  async handleResourceRead(rpc, actor, authMeta = {}) {
    const started = Date.now();
    const uri = String(rpc?.params?.uri || "");
    await this.refreshDiscovery();
    const devices = this.getDevicesList();
    let payload = null;

    if (uri === "relay://devices") {
      payload = {
        hubMode: "tailscale-mesh",
        workerVersion: this.version,
        onlineCount: devices.filter((d) => d.online).length,
        selectedDeviceId: devices.find((d) => d.selected)?.id || null,
        devices
      };
    } else if (uri === "relay://status") {
      payload = {
        ok: true,
        hubMode: "tailscale-mesh",
        workerVersion: this.version,
        protocol: HUB_PROTOCOL_VERSION,
        authMode: authMeta.transport || "loopback",
        verified: Boolean(authMeta.verified),
        actor,
        tailscaleRunning: Boolean(this.lastTailscaleStatus?.running),
        magicDnsSuffix: this.lastTailscaleStatus?.magicDnsSuffix || "",
        onlineCount: devices.filter((d) => d.online).length,
        pairedCount: devices.length,
        selectedDeviceId: devices.find((d) => d.selected)?.id || null
      };
    } else if (uri === "relay://audit") {
      const entries = this.listAudit(30);
      payload = { count: entries.length, entries };
    } else {
      return null;
    }

    this.recordAudit({ actor, mcpMethod: "resources/read", mcpName: uri, status: 200, durationMs: Date.now() - started, ok: true });
    return {
      jsonrpc: "2.0",
      id: rpc?.id ?? null,
      result: {
        contents: [
          {
            uri,
            mimeType: "application/json",
            text: JSON.stringify(payload, null, 2)
          }
        ]
      }
    };
  }

  async handlePromptGet(rpc, actor) {
    const started = Date.now();
    const name = String(rpc?.params?.name || "");
    if (!RELAY_PROMPT_NAMES.has(name)) return null;
    const args = rpc?.params?.arguments && typeof rpc.params.arguments === "object" ? rpc.params.arguments : {};
    await this.refreshDiscovery();
    const devices = this.getDevicesList();
    const promptText = buildRelayPromptText(name, args, devices, {
      version: this.version,
      hubLabel: "Private Desktop MCP Tailnet Hub"
    });
    this.recordAudit({ actor, mcpMethod: "prompts/get", mcpName: name, status: 200, durationMs: Date.now() - started, ok: true });
    return {
      jsonrpc: "2.0",
      id: rpc?.id ?? null,
      result: {
        description: RELAY_PROMPTS.find((p) => p.name === name)?.description || name,
        messages: [{ role: "user", content: { type: "text", text: promptText } }]
      }
    };
  }

  async handleMcpRequest({ method, headers, body, actor = "local-owner", authMeta = {}, signal = null }) {
    const started = Date.now();
    let rpc = null;
    if (body) {
      try {
        rpc = JSON.parse(body);
      } catch {
        rpc = null;
      }
    }

    const mcpMethod = typeof rpc?.method === "string" ? rpc.method : headers["mcp-method"] || method;
    const mcpName =
      mcpMethod === "tools/call" && typeof rpc?.params?.name === "string" ? rpc.params.name : headers["mcp-name"] || "";

    // 1. Built-in Hub meta-tools, resources, prompts
    if (mcpMethod === "tools/call" && RELAY_META_NAMES.has(mcpName)) {
      const payload = await this.handleMetaToolCall(rpc, actor, signal);
      return { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(payload) };
    }
    if (mcpMethod === "resources/read" && String(rpc?.params?.uri || "").startsWith("relay://")) {
      const payload = await this.handleResourceRead(rpc, actor, authMeta);
      if (payload) return { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(payload) };
    }
    if (mcpMethod === "prompts/get" && RELAY_PROMPT_NAMES.has(String(rpc?.params?.name || ""))) {
      const payload = await this.handlePromptGet(rpc, actor);
      if (payload) return { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(payload) };
    }

    // 2. Refresh Tailscale discovery and resolve target device
    await this.refreshDiscovery();
    const devices = this.getDevicesList();
    const onlineDevices = devices.filter((d) => d.online);
    const byId = new Map(devices.map((d) => [d.id, d]));

    let forwardedBody = body;
    let targetQuery = String(headers["x-target-device"] || "").trim();
    if (
      mcpMethod === "tools/call" &&
      rpc?.params?.arguments &&
      typeof rpc.params.arguments === "object" &&
      typeof rpc.params.arguments._device === "string"
    ) {
      targetQuery = rpc.params.arguments._device.trim();
      const cleanedArgs = { ...rpc.params.arguments };
      delete cleanedArgs._device;
      forwardedBody = JSON.stringify({
        ...rpc,
        params: { ...rpc.params, arguments: cleanedArgs }
      });
    }

    let targetDevice = null;
    if (targetQuery) {
      const resolved = resolveDeviceFromList(devices, targetQuery);
      if (resolved.error) {
        this.recordAudit({ actor, mcpMethod, mcpName, status: resolved.status, durationMs: Date.now() - started, ok: false, error: resolved.error });
        const errRes = buildSelfHealingDeviceErrorPayload({
          rpc,
          devices,
          reasonCode: "DEVICE_TARGET_ERROR",
          humanMessage: resolved.error,
          status: resolved.status,
          connectCommand: "npx --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp serve"
        });
        return { status: errRes.status, headers: { "content-type": "application/json" }, body: await errRes.text() };
      }
      targetDevice = resolved.device;
    } else {
      if (this.selectedDeviceId && byId.has(this.selectedDeviceId)) {
        targetDevice = byId.get(this.selectedDeviceId);
      }
      if ((!targetDevice || !targetDevice.online) && onlineDevices.length === 1) {
        targetDevice = onlineDevices[0];
      }
    }

    // 3. Hub-native lifecycle fallback when no single online device is active
    const hubMeta = {
      serverName: "private-desktop-mcp-tailnet-hub",
      version: this.version,
      hubLabel: "Private Desktop MCP Tailnet Hub",
      extraHint: "Devices on your Tailscale network are discovered automatically when running `private-desktop-mcp serve`."
    };

    if (!targetDevice || !targetDevice.online) {
      if (mcpMethod === "initialize" || mcpMethod === "server/discover") {
        this.recordAudit({ actor, mcpMethod, mcpName, status: 200, durationMs: Date.now() - started, ok: true });
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify(buildEdgeInitializePayload(rpc, devices, hubMeta))
        };
      }
      if (mcpMethod === "notifications/initialized") {
        this.recordAudit({ actor, mcpMethod, mcpName: "", status: 202, durationMs: Date.now() - started, ok: true });
        return { status: 202, headers: {}, body: "" };
      }
      if (mcpMethod === "ping") {
        return { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: rpc?.id ?? null, result: {} }) };
      }
      if (mcpMethod === "tools/list") {
        this.recordAudit({ actor, mcpMethod, mcpName, status: 200, durationMs: Date.now() - started, ok: true });
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: rpc?.id ?? null, result: { tools: RELAY_META_TOOLS } })
        };
      }
      if (mcpMethod === "resources/list") {
        this.recordAudit({ actor, mcpMethod, mcpName, status: 200, durationMs: Date.now() - started, ok: true });
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: rpc?.id ?? null, result: { resources: RELAY_RESOURCES } })
        };
      }
      if (mcpMethod === "prompts/list") {
        this.recordAudit({ actor, mcpMethod, mcpName, status: 200, durationMs: Date.now() - started, ok: true });
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: rpc?.id ?? null, result: { prompts: RELAY_PROMPTS } })
        };
      }
    }

    const serveHint = "npx --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp serve";
    if (targetDevice && !targetDevice.online) {
      this.recordAudit({ actor, deviceId: targetDevice.id, deviceName: targetDevice.name, mcpMethod, mcpName, status: 503, durationMs: Date.now() - started, ok: false, error: "Selected device offline" });
      const errRes = buildSelfHealingDeviceErrorPayload({
        rpc,
        devices,
        reasonCode: "SELECTED_DEVICE_OFFLINE",
        humanMessage: `Device "${targetDevice.name}" is offline; call relay_list_devices to refresh Tailscale peers.`,
        status: 503,
        connectCommand: serveHint
      });
      return { status: errRes.status, headers: { "content-type": "application/json" }, body: await errRes.text() };
    }
    if (!targetDevice) {
      if (onlineDevices.length === 0) {
        this.recordAudit({ actor, mcpMethod, mcpName, status: 503, durationMs: Date.now() - started, ok: false, error: "No device online" });
        const errRes = buildSelfHealingDeviceErrorPayload({
          rpc,
          devices,
          reasonCode: "NO_DEVICE_ONLINE",
          humanMessage: "No Tailscale or relay desktop device is currently online.",
          status: 503,
          connectCommand: serveHint
        });
        return { status: errRes.status, headers: { "content-type": "application/json" }, body: await errRes.text() };
      }
      if (onlineDevices.length > 1) {
        this.recordAudit({ actor, mcpMethod, mcpName, status: 409, durationMs: Date.now() - started, ok: false, error: "Multiple devices online" });
        const errRes = buildSelfHealingDeviceErrorPayload({
          rpc,
          devices,
          reasonCode: "MULTIPLE_DEVICES_ONLINE",
          humanMessage: "Multiple devices online; call relay_select_device or pass _device on the tool call.",
          status: 409,
          connectCommand: serveHint
        });
        return { status: errRes.status, headers: { "content-type": "application/json" }, body: await errRes.text() };
      }
      targetDevice = onlineDevices[0];
    }

    // 4. Hub-level read-only lock check before crossing the network
    const callArgs = rpc?.params?.arguments && typeof rpc.params.arguments === "object" ? rpc.params.arguments : {};
    if (targetDevice.readOnly && mcpMethod === "tools/call" && !isCallPermittedUnderReadOnlyLock(mcpName, callArgs)) {
      const msg = `Blocked by Tailnet Hub: device "${targetDevice.name}" is locked in read-only mode (call relay_set_device_policy to unlock).`;
      this.recordAudit({ actor, deviceId: targetDevice.id, deviceName: targetDevice.name, mcpMethod, mcpName, status: 403, durationMs: Date.now() - started, ok: false, error: "Device read-only lock" });
      return { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(jsonRpcPayload(rpc?.id ?? null, msg, true)) };
    }

    // 4b. Cached tools/list fast path (<1ms without probing peer over network)
    if (mcpMethod === "tools/list" && headers["x-no-cache"] !== "1") {
      const cached = this.toolManifests.get(targetDevice.id);
      if (cached && cached.expiresAt > Date.now()) {
        const filtered = targetDevice.readOnly
          ? cached.tools.filter((t) => READONLY_UPSTREAM_TOOLS.has(t?.name))
          : cached.tools;
        const merged = injectMetaToolsIntoBody(
          JSON.stringify({ jsonrpc: "2.0", id: rpc?.id ?? null, result: { tools: filtered } }),
          "application/json"
        );
        this.recordAudit({ actor, deviceId: targetDevice.id, deviceName: targetDevice.name, mcpMethod, mcpName: "tools/list(cached)", status: 200, durationMs: Date.now() - started, ok: true });
        return { status: 200, headers: { "content-type": "application/json", "x-pcc-hub-cache": "HIT" }, body: merged };
      }
    }

    // 5. Route to the target device via its active transport (local, Tailscale HTTP, or WS relay)
    let res;
    if (targetDevice.source === "local" && this.localDevice?.localBridge) {
      res = await this.localDevice.localBridge.forwardRequest({
        id: crypto.randomUUID(),
        method,
        headers,
        body: forwardedBody,
        signal,
        timeoutMs: this.upstreamTimeoutMs,
        sourceLabel: "hub-local"
      });
    } else if (targetDevice.mcpUrl) {
      res = await this.forwardToHttpPeer(targetDevice, {
        method,
        headers,
        body: forwardedBody,
        mcpMethod,
        signal
      });
    } else {
      res = await this.forwardToWsDevice(targetDevice.id, {
        method,
        headers,
        body: forwardedBody,
        signal
      });
    }

    let responseBody = [202, 204].includes(res.status) ? "" : String(res.body || "");
    const resContentType = res.headers?.["content-type"] || "";
    if (responseBody && res.status >= 200 && res.status < 300) {
      if (mcpMethod === "tools/list") {
        try {
          const parsedTools = JSON.parse(responseBody);
          if (Array.isArray(parsedTools?.result?.tools)) {
            this.toolManifests.set(targetDevice.id, {
              tools: parsedTools.result.tools.slice(0, 250),
              expiresAt: Date.now() + 60000
            });
          }
        } catch {}
        responseBody = injectMetaToolsIntoBody(responseBody, resContentType);
      } else if (mcpMethod === "initialize" || mcpMethod === "server/discover") {
        responseBody = enrichInitializeBody(responseBody, resContentType, devices, hubMeta);
      } else if (mcpMethod === "resources/list") {
        responseBody = injectRelayResourcesIntoBody(responseBody, resContentType);
      } else if (mcpMethod === "prompts/list") {
        responseBody = injectRelayPromptsIntoBody(responseBody, resContentType);
      }
    }

    const ok = res.status >= 200 && res.status < 400;
    this.recordAudit({
      actor,
      deviceId: targetDevice.id,
      deviceName: targetDevice.name,
      mcpMethod,
      mcpName,
      status: res.status || 502,
      durationMs: Date.now() - started,
      ok,
      error: ok ? "" : `HTTP ${res.status || 502}`
    });

    const outHeaders = { "cache-control": "no-store" };
    for (const k of ["content-type", "mcp-session-id", "mcp-protocol-version"]) {
      if (res.headers?.[k]) outHeaders[k] = res.headers[k];
    }
    return { status: res.status || 502, headers: outHeaders, body: responseBody };
  }

  // --- Self-hosted WebSocket Relay compatibility (/relay/* + /admin/*) ---

  handlePairStart(bodyObj, approvalBaseUrl) {
    const name = sanitizeLabel(bodyObj?.name, "Desktop", 40);
    const now = Date.now();
    for (const [k, v] of this.pendingPairs) {
      if (v.expires < now) this.pendingPairs.delete(k);
    }
    if (this.pendingPairs.size > 20) {
      return { status: 429, body: { error: "Too many pending devices" } };
    }
    const id = crypto.randomUUID();
    const proof = randomHex(32);
    const code = randomHex(5).toUpperCase();
    this.pendingPairs.set(id, { id, proof, code, name, expires: now + 3600000, approved: false });
    return {
      status: 200,
      body: {
        pairId: id,
        proof,
        code,
        approvalUrl: `${approvalBaseUrl}/admin/devices`,
        expiresIn: 3600
      }
    };
  }

  handlePairPoll(bodyObj) {
    const r = this.pendingPairs.get(String(bodyObj?.pairId || ""));
    if (!r || !constantTimeEqual(r.proof, String(bodyObj?.proof || "")) || r.expires < Date.now()) {
      return { status: 404, body: { error: "Pairing expired" } };
    }
    if (!r.approved) return { status: 200, body: { status: "pending" } };
    this.pendingPairs.delete(r.id);
    return { status: 200, body: { status: "approved", deviceId: r.deviceId, token: r.token } };
  }

  approvePair(pairId) {
    const p = this.pendingPairs.get(String(pairId || ""));
    if (!p || p.expires < Date.now() || p.approved) return false;
    const deviceId = crypto.randomUUID();
    const token = randomHex(32);
    this.pairedDevices.set(deviceId, {
      id: deviceId,
      name: p.name,
      hash: sha256Hex(token),
      approvedAt: new Date().toISOString(),
      readOnly: false
    });
    this.pendingPairs.set(p.id, { ...p, approved: true, deviceId, token, expires: Date.now() + 600000 });
    this.saveState();
    return true;
  }

  authenticateWsDevice(headers) {
    const id = String(headers["x-device-id"] || "");
    const auth = String(headers["authorization"] || "");
    if (!id || !/^Bearer [a-f0-9]{64}$/.test(auth)) return null;
    const dev = this.pairedDevices.get(id);
    if (!dev) return null;
    if (!constantTimeEqual(dev.hash, sha256Hex(auth.slice(7)))) return null;
    return dev;
  }

  attachWsDevice(ws, device, headers) {
    const prev = this.wsConnections.get(device.id);
    if (prev && prev.ws !== ws) {
      try {
        prev.ws.close(1000, "Reconnected");
      } catch {}
    }
    const nowIso = new Date().toISOString();
    const meta = {
      deviceId: device.id,
      name: device.name,
      platform: sanitizeShort(headers["x-device-platform"] || device.platform || "unknown", 24),
      arch: sanitizeShort(headers["x-device-arch"] || device.arch || "", 16),
      cliVersion: sanitizeShort(headers["x-device-version"] || device.cliVersion || "", 24),
      clientMode: sanitizeShort(headers["x-device-mode"] || device.clientMode || "FULL", 24),
      connectedAt: nowIso
    };
    this.pairedDevices.set(device.id, { ...device, ...meta, lastSeen: nowIso });
    this.saveState();
    this.wsConnections.set(device.id, { ws, meta });

    ws.on("message", (raw) => {
      const text = String(raw);
      if (text === "ping") {
        try {
          ws.send("pong");
        } catch {}
        return;
      }
      let d;
      try {
        d = JSON.parse(text);
      } catch {
        return;
      }
      if (d?.kind === "ping") {
        try {
          ws.send(JSON.stringify({ kind: "pong", id: d.id, ts: Date.now() }));
        } catch {}
        return;
      }
      if (d?.kind === "manifest" && Array.isArray(d.tools)) {
        const sanitizedTools = d.tools
          .filter((t) => t && typeof t === "object" && typeof t.name === "string" && t.name.length > 0 && t.name.length <= 128)
          .slice(0, 250);
        this.toolManifests.set(device.id, { tools: sanitizedTools, expiresAt: Date.now() + 300000 });
        const ctx = sanitizeContext(d.context);
        if (ctx) this.deviceContexts.set(device.id, ctx);
        return;
      }
      if (d?.kind === "pong" && d.id && this.wsPings.has(d.id)) {
        const slot = this.wsPings.get(d.id);
        if (slot.ws === ws) {
          this.wsPings.delete(d.id);
          slot.resolve({
            uptimeMs: d.uptimeMs,
            gatewayReady: d.gatewayReady,
            mode: d.mode,
            cliVersion: d.version
          });
        }
        return;
      }
      const slot = d?.id && this.wsInflight.get(d.id);
      if (d?.kind === "response" && slot && slot.ws === ws) {
        this.wsInflight.delete(d.id);
        slot.resolve({
          status: Number(d.status) || 500,
          headers: d.headers || {},
          body: String(d.body || "")
        });
      }
    });

    const onDisconnect = () => {
      this.toolManifests.delete(device.id);
      this.deviceContexts.delete(device.id);
      const current = this.wsConnections.get(device.id);
      if (current?.ws === ws) this.wsConnections.delete(device.id);
      for (const [reqId, p] of this.wsInflight) {
        if (p.ws === ws) {
          this.wsInflight.delete(reqId);
          p.resolve({ status: 503, headers: { "content-type": "application/json" }, body: '{"error":"Device disconnected"}' });
        }
      }
      for (const [pingId, p] of this.wsPings) {
        if (p.ws === ws) {
          this.wsPings.delete(pingId);
          p.resolve({ ok: false, error: "Device disconnected" });
        }
      }
    };
    ws.on("close", onDisconnect);
    ws.on("error", onDisconnect);
  }

  renderDashboardHtml(actor, authMode) {
    const devices = this.getDevicesList();
    const audits = this.listAudit(30);
    const now = Date.now();
    const form = (act, id, label, extra = "") =>
      `<form action="/admin/${act}" method="post"><input type="hidden" name="id" value="${esc(id)}">${extra}<button>${esc(label)}</button></form>`;

    const pRows =
      [...this.pendingPairs.values()]
        .filter((x) => !x.approved && x.expires > now)
        .map((x) => `<li><b>${esc(x.name)}</b> — 配对码 <code>${esc(x.code)}</code> ${form("approve", x.id, "批准设备")}</li>`)
        .join("") || "<li>暂无待批准的 WebSocket 设备（Tailscale Serve 节点会自动发现，无需配对）</li>";

    const dRows =
      devices
        .map((x) => {
          const badges = [
            x.online ? '<span class="b ok">在线</span>' : '<span class="b off">离线</span>',
            `<span class="b tr">${esc(x.transport || "mesh")}</span>`,
            x.selected ? '<span class="b sel">当前选中</span>' : "",
            x.readOnly ? '<span class="b ro">Hub 只读锁定</span>' : "",
            x.clientMode === "READONLY" ? '<span class="b ro">节点只读</span>' : ""
          ]
            .filter(Boolean)
            .join(" ");
          const meta = [x.platform, x.arch, x.dnsName || x.ipv4 || "", x.cliVersion ? "v" + x.cliVersion : ""]
            .filter(Boolean)
            .join(" · ");
          return (
            `<li><div><b>${esc(x.name)}</b> ${badges}<div class="meta">${esc(x.id)} · ${esc(meta)}</div></div>` +
            `<div class="actions">` +
            form("select", x.id, "选择此设备") +
            form("readonly", x.id, x.readOnly ? "解除只读锁定" : "锁定为只读") +
            form("rename", x.id, "重命名", '<input name="name" placeholder="新名称" maxlength="40">') +
            (x.source === "ws-relay" ? form("revoke", x.id, "撤销授权") : "") +
            `</div></li>`
          );
        })
        .join("") || "<li>暂无已发现或已配对的设备</li>";

    const aRows =
      audits
        .map(
          (a) =>
            `<tr><td>${esc(a.ts.slice(11, 19))}</td><td>${esc(a.deviceName || a.deviceId.slice(0, 8))}</td><td><code>${esc(a.mcpName || a.mcpMethod)}</code></td><td>${a.ok ? "OK" : "ERR"} (${esc(a.status)})</td><td>${esc(a.durationMs)}ms</td><td>${esc(a.actor)}</td></tr>`
        )
        .join("") || '<tr><td colspan="6">暂无审计记录</td></tr>';

    return (
      '<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
      "<title>Private Desktop MCP · Tailnet Hub</title>" +
      "<style>" +
      "body{font:15px/1.5 system-ui;max-width:920px;margin:2rem auto;padding:1rem;background:#f6f7f9;color:#111}" +
      "ul{list-style:none;padding:0}li{margin:.8rem 0;padding:1rem;background:#fff;border-radius:12px;box-shadow:0 1px 3px rgba(0,0,0,.06)}" +
      ".meta{color:#666;font-size:12px;margin-top:.2rem}.actions{margin-top:.6rem;display:flex;flex-wrap:wrap;gap:.4rem;align-items:center}" +
      "form{display:inline-flex;gap:.3rem;align-items:center}button{padding:.35rem .7rem;border-radius:6px;border:1px solid #ccc;background:#fff;cursor:pointer}" +
      "input{padding:.3rem .5rem;border-radius:6px;border:1px solid #ccc;width:120px}" +
      ".b{display:inline-block;padding:.1rem .45rem;border-radius:999px;font-size:12px;margin-left:.3rem}" +
      ".b.ok{background:#dcfce7;color:#166534}.b.off{background:#e5e7eb;color:#374151}.b.sel{background:#dbeafe;color:#1e40af}.b.ro{background:#fef3c7;color:#92400e}.b.tr{background:#ede9fe;color:#5b21b6}" +
      ".banner{padding:.6rem .9rem;border-radius:8px;font-size:13px;background:#ecfdf5;color:#065f46}" +
      "table{width:100%;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden;font-size:13px}th,td{padding:.5rem .7rem;border-bottom:1px solid #eee;text-align:left}" +
      "</style>" +
      `<h1>Private Desktop MCP · Tailnet Mesh Hub <small>v${esc(this.version)}</small></h1>` +
      `<p class="banner">认证模式：${esc(authMode)} · 当前身份：${esc(actor)}</p>` +
      `<h2>待批准（WebSocket 中继设备）</h2><ul>${pRows}</ul>` +
      `<h2>在线与已知设备（Tailscale 自动发现 + 中继）</h2><ul>${dRows}</ul>` +
      `<h2>最近调用审计（仅元数据）</h2><table><thead><tr><th>UTC</th><th>设备</th><th>工具/方法</th><th>状态</th><th>耗时</th><th>操作者</th></tr></thead><tbody>${aRows}</tbody></table>` +
      '<p><a href="/admin/devices">刷新</a></p></html>'
    );
  }
}

/**
 * Starts the Tailnet Mesh Hub HTTP/WS server.
 * - Default (`exposeTailscale: false`): listens strictly on `127.0.0.1:<port>` (Host + Origin guarded, optional Bearer token).
 * - Exposed (`exposeTailscale: true`): serves over Tailscale (`serve` HTTPS or `direct` Tailnet IP) with fail-closed Tailscale identity verification.
 */
export async function startTailnetMeshHubServer({
  hub = null,
  hubOptions = {},
  port = DEFAULT_HUB_PORT,
  exposeTailscale = false,
  tsStatus = null,
  preferDirect = false,
  tsHttpsPort = DEFAULT_TAILSCALE_HTTPS_PORT,
  tsDirectPort = DEFAULT_TAILSCALE_DIRECT_PORT,
  allowedUsers = [],
  allowedTags = [],
  sharedToken = "",
  maxRequestBytes = DEFAULT_MAX_REQUEST_BYTES,
  whoisFn = null,
  spawnServeFn = spawnTailscaleServe,
  skipServeSpawn = false,
  log = logLine
} = {}) {
  const meshHub = hub || new TailnetMeshHub(hubOptions);
  let mode = "loopback";
  let bindHost = "127.0.0.1";
  let listenPort = port;
  let effectiveTsStatus = tsStatus;

  if (exposeTailscale) {
    effectiveTsStatus = effectiveTsStatus || getTailscaleStatus();
    if (!effectiveTsStatus?.running || !effectiveTsStatus?.self) {
      throw new Error("Tailscale is not running; cannot start Hub with --expose-tailscale.");
    }
    const urls = buildTailscaleNodeUrls(effectiveTsStatus, { httpsPort: tsHttpsPort, directPort: tsDirectPort });
    mode = !preferDirect && urls.httpsEnabled ? "serve" : "direct";
    bindHost = mode === "serve" ? "127.0.0.1" : effectiveTsStatus.self.ipv4;
    listenPort = mode === "serve" ? port : tsDirectPort;
  }

  const resolvedWhois =
    exposeTailscale ? whoisFn || createWhoIsResolver({ bin: effectiveTsStatus?.bin || "tailscale" }) : null;

  let actualPort = listenPort;
  let allowedHosts = [];
  let endpointBase = "";
  let serveHandle = null;

  const authorizeOwner = async (req, { allowSameOrigin = false } = {}) => {
    if (exposeTailscale) {
      return authorizeTailscaleRequest({
        mode,
        headers: req.headers,
        remoteAddress: req.socket?.remoteAddress || "",
        selfStatus: effectiveTsStatus,
        allowedUsers,
        allowedTags,
        sharedToken,
        allowedHosts,
        allowSameOrigin,
        whoisFn: resolvedWhois
      });
    }

    // Strict loopback guard (anti-DNS-rebinding, anti-CSRF, optional Bearer token)
    if (!isLoopbackIp(req.socket?.remoteAddress || "")) {
      return { ok: false, status: 403, error: "Forbidden: local hub accepts loopback connections only" };
    }
    if (!isAllowedLocalhostHeader(req.headers.host, actualPort)) {
      return { ok: false, status: 403, error: "Forbidden: invalid Host header" };
    }
    if (req.headers.origin) {
      if (!allowSameOrigin) {
        return { ok: false, status: 403, error: "Forbidden: browser Origin not allowed on local hub" };
      }
      let originHost = "";
      try {
        originHost = new URL(req.headers.origin).host.toLowerCase();
      } catch {
        originHost = "";
      }
      if (!originHost || originHost !== String(req.headers.host || "").trim().toLowerCase()) {
        return { ok: false, status: 403, error: "Forbidden: cross-origin admin POST rejected" };
      }
    }
    if (sharedToken) {
      const auth = String(req.headers.authorization || "");
      const prefix = "Bearer ";
      if (!auth.startsWith(prefix) || !constantTimeEqual(auth.slice(prefix.length), sharedToken)) {
        return { ok: false, status: 401, error: "Unauthorized: invalid hub bearer token" };
      }
    }
    return { ok: true, verified: true, transport: "loopback", actor: "local-owner" };
  };

  const validateRelayTransportBoundary = (req) => {
    const remote = req.socket?.remoteAddress || "";
    const host = String(req.headers.host || "").trim().toLowerCase();
    if (req.headers.origin) {
      return { ok: false, status: 403, error: "Forbidden: browser Origin not allowed on relay endpoints" };
    }
    if (allowedHosts.length > 0 && !allowedHosts.includes(host)) {
      return { ok: false, status: 403, error: "Forbidden: invalid Host header" };
    }
    if (mode === "direct") {
      if (!isTailscaleIp(remote)) {
        return { ok: false, status: 403, error: "Forbidden: relay endpoint requires Tailscale source IP" };
      }
    } else if (!isLoopbackIp(remote)) {
      return { ok: false, status: 403, error: "Forbidden: relay endpoint requires loopback transport" };
    }
    return { ok: true };
  };

  // Relay pairing is the pre-credential bootstrap, so it cannot require device
  // credentials. It must still honour the configured identity/token policy:
  // otherwise any tailnet peer could enqueue unapproved pair requests and
  // exhaust the pending-pair quota (20 entries, 1h TTL).
  const authorizeRelayRequest = async (req) => {
    const boundary = validateRelayTransportBoundary(req);
    if (!boundary.ok) return boundary;
    const auth = await authorizeOwner(req);
    if (!auth.ok) return auth;
    return { ...auth, transport: auth.transport || "loopback" };
  };

  const wss = new WebSocketServer({ noServer: true });

  const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url || "/", "http://localhost");
    const pathname = parsedUrl.pathname;
    const method = req.method || "GET";

    try {
      // Relay compatibility endpoints for push-WS devices
      if (pathname === "/relay/status" && method === "GET") {
        const auth = await authorizeRelayRequest(req);
        if (!auth.ok) {
          sendJson(res, auth.status, { error: auth.error });
          return;
        }
        sendJson(res, 200, {
          ok: true,
          kind: "tailscale-mesh-hub",
          version: meshHub.version,
          protocol: HUB_PROTOCOL_VERSION,
          features: [
            "tailscale-discovery",
            "heartbeat",
            "meta-tools",
            "device-targeting",
            "cancel",
            "audit",
            "readonly-lock",
            "agent-native-discovery",
            "mcp-resources",
            "mcp-prompts",
            "self-healing-errors"
          ]
        });
        return;
      }

      if (pathname === "/relay/pair/start" && method === "POST") {
        const auth = await authorizeRelayRequest(req);
        if (!auth.ok) {
          sendJson(res, auth.status, { error: auth.error });
          return;
        }
        const raw = await readIncomingBody(req, 65536);
        const bodyObj = JSON.parse(raw || "{}");
        const out = meshHub.handlePairStart(bodyObj, endpointBase);
        sendJson(res, out.status, out.body);
        return;
      }

      if (pathname === "/relay/pair/poll" && method === "POST") {
        const auth = await authorizeRelayRequest(req);
        if (!auth.ok) {
          sendJson(res, auth.status, { error: auth.error });
          return;
        }
        const raw = await readIncomingBody(req, 65536);
        const bodyObj = JSON.parse(raw || "{}");
        const out = meshHub.handlePairPoll(bodyObj);
        sendJson(res, out.status, out.body);
        return;
      }

      // Owner-protected endpoints: /healthz, /mcp, /admin/*
      const isAdmin = pathname.startsWith("/admin/");
      const auth = await authorizeOwner(req, { allowSameOrigin: isAdmin && method === "POST" });
      if (!auth.ok) {
        sendJson(res, auth.status || 403, { error: auth.error });
        return;
      }

      if (pathname === "/healthz" && method === "GET") {
        const devices = meshHub.getDevicesList();
        sendJson(res, 200, {
          ok: true,
          kind: "tailscale-mesh-hub",
          mode,
          onlineCount: devices.filter((d) => d.online).length,
          deviceCount: devices.length
        });
        return;
      }

      if (pathname === "/mcp") {
        if (method === "GET") {
          res.writeHead(405, { allow: "POST, DELETE", "cache-control": "no-store" });
          res.end("POST/DELETE only");
          return;
        }
        if (method !== "POST" && method !== "DELETE") {
          res.writeHead(405, { allow: "POST, DELETE", "cache-control": "no-store" });
          res.end("Method not allowed");
          return;
        }

        const body = method === "DELETE" ? "" : await readIncomingBody(req, maxRequestBytes);
        const ac = new AbortController();
        const onClose = () => {
          if (!res.writableEnded) {
            try {
              ac.abort(new Error("Client aborted"));
            } catch {}
          }
        };
        res.on("close", onClose);
        try {
          const out = await meshHub.handleMcpRequest({
            method,
            headers: req.headers,
            body,
            actor: auth.actor,
            authMeta: auth,
            signal: ac.signal
          });
          if (!res.writableEnded) {
            res.writeHead(out.status || 200, { "cache-control": "no-store", ...(out.headers || {}) });
            if (out.status === 202 || out.status === 204) res.end();
            else res.end(out.body || "");
          }
        } finally {
          res.off("close", onClose);
        }
        return;
      }

      if (pathname === "/admin/devices" && method === "GET") {
        await meshHub.refreshDiscovery();
        sendHtml(res, 200, meshHub.renderDashboardHtml(auth.actor, auth.transport));
        return;
      }

      if (isAdmin && method === "POST") {
        const raw = await readIncomingBody(req, 65536);
        const ct = String(req.headers["content-type"] || "");
        const params = ct.includes("form-urlencoded")
          ? Object.fromEntries(new URLSearchParams(raw))
          : JSON.parse(raw || "{}");
        const id = String(params.id || "");

        if (pathname === "/admin/approve") {
          if (!meshHub.approvePair(id)) {
            res.writeHead(400).end("Expired");
            return;
          }
        } else if (pathname === "/admin/select") {
          if (!meshHub.getDevicesList().some((d) => d.id === id)) {
            res.writeHead(404).end("Unknown");
            return;
          }
          meshHub.selectedDeviceId = id;
          meshHub.saveState();
        } else if (pathname === "/admin/readonly") {
          const current = meshHub.getDevicesList().find((d) => d.id === id);
          if (!current) {
            res.writeHead(404).end("Unknown");
            return;
          }
          const ov = meshHub.policyOverrides.get(id) || {};
          meshHub.policyOverrides.set(id, { ...ov, readOnly: !current.readOnly });
          meshHub.saveState();
        } else if (pathname === "/admin/rename") {
          const current = meshHub.getDevicesList().find((d) => d.id === id);
          if (!current) {
            res.writeHead(404).end("Unknown");
            return;
          }
          const ov = meshHub.policyOverrides.get(id) || {};
          const nextName = sanitizeLabel(params.name, current.name || "Device", 40);
          meshHub.policyOverrides.set(id, { ...ov, name: nextName });
          meshHub.saveState();
        } else if (pathname === "/admin/revoke") {
          meshHub.pairedDevices.delete(id);
          if (meshHub.selectedDeviceId === id) meshHub.selectedDeviceId = "";
          const conn = meshHub.wsConnections.get(id);
          if (conn) {
            try {
              conn.ws.close(1008, "Revoked");
            } catch {}
          }
          meshHub.saveState();
        } else {
          sendJson(res, 404, { error: "Not found" });
          return;
        }
        res.writeHead(303, { location: "/admin/devices" }).end();
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, err?.statusCode || 500, { error: String(err?.message || err).slice(0, 180) });
    }
  });

  server.on("upgrade", (req, socket, head) => {
    const pathname = new URL(req.url || "/", "http://localhost").pathname;
    if (pathname !== "/relay/ws") {
      socket.write("HTTP/1.1 404 Not Found\r\n\r\n");
      socket.destroy();
      return;
    }
    const boundary = validateRelayTransportBoundary(req);
    if (!boundary.ok) {
      socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      socket.destroy();
      return;
    }
    const dev = meshHub.authenticateWsDevice(req.headers);
    if (!dev) {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      meshHub.attachWsDevice(ws, dev, req.headers);
    });
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(listenPort, bindHost, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  actualPort = typeof addr === "object" && addr ? addr.port : listenPort;

  if (exposeTailscale && effectiveTsStatus?.self) {
    const dns = stripTrailingDot(effectiveTsStatus.self.dnsName || "").toLowerCase();
    const shortHost = String(effectiveTsStatus.self.hostName || "").trim().toLowerCase();
    const ipv4 = String(effectiveTsStatus.self.ipv4 || "").trim();
    const hostSet = new Set();
    if (mode === "serve") {
      hostSet.add(`127.0.0.1:${actualPort}`);
      hostSet.add(`localhost:${actualPort}`);
      hostSet.add(`[::1]:${actualPort}`);
      if (dns) {
        hostSet.add(dns);
        hostSet.add(`${dns}:${tsHttpsPort}`);
      }
      if (shortHost) {
        hostSet.add(shortHost);
        hostSet.add(`${shortHost}:${tsHttpsPort}`);
      }
      if (ipv4) {
        hostSet.add(ipv4);
        hostSet.add(`${ipv4}:${tsHttpsPort}`);
      }
      const urls = buildTailscaleNodeUrls(effectiveTsStatus, { httpsPort: tsHttpsPort, directPort: tsDirectPort });
      endpointBase = urls.httpsBase || `http://127.0.0.1:${actualPort}`;
      if (!skipServeSpawn) {
        let earlyExit = null;
        serveHandle = spawnServeFn({
          bin: effectiveTsStatus.bin || "tailscale",
          localPort: actualPort,
          httpsPort: tsHttpsPort,
          onLog: log,
          onExit: (code) => {
            earlyExit = code;
          }
        });
        await new Promise((r) => setTimeout(r, 350));
        if (earlyExit !== null && earlyExit !== 0) {
          await new Promise((r) => server.close(() => r()));
          throw new Error(
            `tailscale serve failed for hub (exit ${earlyExit}). Enable Tailscale Serve/HTTPS in your tailnet or pass --ts-direct.`
          );
        }
      }
    } else {
      hostSet.add(`${bindHost}:${actualPort}`);
      if (dns) hostSet.add(`${dns}:${actualPort}`);
      if (shortHost) hostSet.add(`${shortHost}:${actualPort}`);
      endpointBase = `http://${bindHost}:${actualPort}`;
    }
    allowedHosts = [...hostSet];
  } else {
    endpointBase = `http://127.0.0.1:${actualPort}`;
    allowedHosts = [`127.0.0.1:${actualPort}`, `localhost:${actualPort}`, `[::1]:${actualPort}`];
  }

  // Trigger initial Tailscale peer discovery before advertising readiness
  await meshHub.refreshDiscovery({ force: true });

  const close = async () => {
    try {
      serveHandle?.stop();
    } catch {}
    for (const { ws } of meshHub.wsConnections.values()) {
      try {
        ws.close(1001, "Hub shutting down");
      } catch {}
    }
    try {
      wss.close();
    } catch {}
    await new Promise((resolve) => {
      try {
        server.close(() => resolve());
      } catch {
        resolve();
      }
    });
  };

  return {
    hub: meshHub,
    server,
    mode,
    bindHost,
    port: actualPort,
    endpointBase,
    endpointUrl: `${endpointBase}/mcp`,
    adminUrl: `${endpointBase}/admin/devices`,
    close
  };
}
