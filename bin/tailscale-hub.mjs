import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import { WebSocketServer, WebSocket } from "ws";
import { Agent as UndiciDirectAgent } from "undici";
import {
  HUB_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, DEFAULT_HUB_VERSION, negotiateProtocolVersion,
  escHtml as esc, constantTimeEqual, sanitizeLabel, sanitizeShort, sanitizeDeviceId, sanitizeContext, sanitizePublicKey,
  normalizeAuditEntry, runPool, resolveDeviceFromList, createWsRpcChannel, createMcpHubCore, renderAdminDashboard
} from "../core/mcp-hub.mjs";
import { isTailscaleIp, isTailscaleTarget } from "./proxy.mjs";
import { logLine, writeFileAtomic } from "./logging.mjs";
import {
  DEFAULT_TAILSCALE_HTTPS_PORT, DEFAULT_TAILSCALE_DIRECT_PORT, authorizeTailscaleRequest,
  buildAllowedTailscaleHosts, buildTailscaleNodeUrls, createWhoIsResolver, getTailscaleStatus,
  getTailscaleStatusAsync, isLoopbackIp, spawnTailscaleServe, startServeWithCheck, stripTrailingDot
} from "./tailscale.mjs";
import { parseRequestPathname, readIncomingBody, sendJson, serveMcpEndpoint } from "./tailscale-node.mjs";

export const DEFAULT_HUB_PORT = 8720;
const DEFAULT_MAX_REQUEST_BYTES = 16 * 1024 * 1024;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 300000;
const DISCOVERY_DEBOUNCE_MS = 3000;
const PROBE_TIMEOUT_MS = 1800;
const PROBE_CONCURRENCY = 8;

const sha256Hex = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const randomHex = (n) => crypto.randomBytes(n).toString("hex");

export function parseStaticPeerSpec(rawSpec) {
  const raw = String(rawSpec || "").trim();
  if (!raw) return null;
  let explicitName = "", rawUrl = raw;
  const eq = raw.indexOf("=");
  if (eq > 0 && !raw.slice(0, eq).includes("://")) { explicitName = raw.slice(0, eq).trim(); rawUrl = raw.slice(eq + 1).trim(); }
  let parsed;
  try { parsed = new URL(rawUrl); } catch { throw new Error(`Invalid peer URL "${rawSpec}"`); }
  if (!["http:", "https:"].includes(parsed.protocol)) throw new Error(`Unsupported peer URL protocol "${parsed.protocol}" in "${rawSpec}"`);
  const baseUrl = parsed.origin + parsed.pathname.replace(/\/mcp\/?$/i, "").replace(/\/+$/, "");
  return {
    id: `peer:${sha256Hex(baseUrl).slice(0, 16)}`, name: sanitizeLabel(explicitName || parsed.hostname.split(".")[0], "Peer", 40),
    hasExplicitName: Boolean(explicitName), baseUrl, mcpUrl: `${baseUrl}/mcp`, nodeInfoUrl: `${baseUrl}/pcc/node-info`,
    hostName: parsed.hostname, dnsName: parsed.hostname.endsWith(".ts.net") ? parsed.hostname : "",
    ipv4: isTailscaleIp(parsed.hostname) ? parsed.hostname : "",
    transport: parsed.protocol === "https:" ? "tailscale-https" : isTailscaleIp(parsed.hostname) ? "tailscale-direct" : "static-http"
  };
}

function sendHtml(res, status, markup) {
  if (res.writableEnded) return;
  res.writeHead(status, { "content-type": "text/html;charset=utf-8", "cache-control": "no-store", "content-security-policy": "default-src 'none';style-src 'unsafe-inline';form-action 'self';frame-ancestors 'none'" });
  res.end(markup);
}

export class TailnetMeshHub {
  constructor({
    version = DEFAULT_HUB_VERSION, statePath = "", staticPeers = [], localDevice = null, peerToken = "",
    tsHttpsPort = DEFAULT_TAILSCALE_HTTPS_PORT, tsDirectPort = DEFAULT_TAILSCALE_DIRECT_PORT,
    preferDirect = false, discoverTailscale = true, includeSelfPeer = false, peerTags = [],
    allowAllTailnetPeers = false, defaultDevice = "", getTailscaleStatusFn = getTailscaleStatusAsync,
    fetcher = null, upstreamTimeoutMs = DEFAULT_UPSTREAM_TIMEOUT_MS, probeTimeoutMs = PROBE_TIMEOUT_MS, log = logLine
  } = {}) {
    Object.assign(this, {
      version, statePath, peerToken: String(peerToken || ""), tsHttpsPort: Number(tsHttpsPort) || DEFAULT_TAILSCALE_HTTPS_PORT,
      tsDirectPort: Number(tsDirectPort) || DEFAULT_TAILSCALE_DIRECT_PORT, preferDirect: Boolean(preferDirect),
      discoverTailscale: Boolean(discoverTailscale), includeSelfPeer: Boolean(includeSelfPeer),
      allowAllTailnetPeers: Boolean(allowAllTailnetPeers), defaultDevice: String(defaultDevice || "").trim(),
      getTailscaleStatusFn, upstreamTimeoutMs, probeTimeoutMs, log, localDevice, directAgent: null
    });
    this.peerTags = new Set((peerTags || []).map((t) => { const s = String(t || "").trim().toLowerCase(); return s ? (s.startsWith("tag:") ? s : `tag:${s}`) : ""; }).filter(Boolean));
    this.fetcher = fetcher || ((url, init = {}) => {
      if (isTailscaleTarget(url) && !init.dispatcher) {
        if (!this.directAgent) this.directAgent = new UndiciDirectAgent({ keepAliveTimeout: 5000 });
        return fetch(url, { ...init, dispatcher: this.directAgent });
      }
      return fetch(url, init);
    });
    this.staticPeers = (staticPeers || []).map((p) => (typeof p === "string" ? parseStaticPeerSpec(p) : p)).filter(Boolean);
    this.selectedDeviceId = "";
    this.policyOverrides = new Map(); this.pairedDevices = new Map(); this.pendingPairs = new Map();
    this.wsConnections = new Map(); this.discoveredDevices = new Map(); this.upstreamSessions = new Map();
    this.sessionInitPromises = new Map(); this.toolManifests = new Map(); this.deviceContexts = new Map(); this.devicePublicKeys = new Map();
    this.lastDiscoveryAt = 0; this.discoveryPromise = null; this.lastTailscaleStatus = null; this.audits = [];

    this.wsChannel = createWsRpcChannel({
      defaultTimeoutMs: upstreamTimeoutMs,
      onManifest: (_ws, deviceId, tools, machineCtx, e2eePublicKey) => {
        this.toolManifests.set(deviceId, { tools, expiresAt: Date.now() + 300000 });
        if (machineCtx) this.deviceContexts.set(deviceId, machineCtx);
        if (e2eePublicKey) this.devicePublicKeys.set(deviceId, e2eePublicKey);
      }
    });
    this.wsInflight = this.wsChannel.inflight;
    this.wsPings = this.wsChannel.pings;

    this.core = createMcpHubCore({
      version: this.version, serverName: "private-desktop-mcp-tailnet-hub", hubLabel: "Private Desktop MCP Tailnet Hub",
      hubMode: "tailscale-mesh", cacheHeaderName: "x-pcc-hub-cache",
      extraHint: "Devices on your Tailscale network are discovered automatically when running `private-desktop-mcp serve`.",
      connectCommand: "npx --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp serve",
      readOnlyBlockMessage: (d) => `Blocked by Tailnet Hub: device "${d.name}" is locked in read-only mode (call relay_set_device_policy to unlock).`,
      offlineMessage: (d) => `Device "${d.name}" is offline; call relay_list_devices to refresh Tailscale peers.`,
      noDeviceMessage: "No Tailscale or relay desktop device is currently online.",
      multipleDevicesMessage: "Multiple devices online; call relay_select_device or pass _device on the tool call.",
      listDevices: async ({ refresh = false, force = false } = {}) => { if (refresh) await this.refreshDiscovery({ force }); return this.getDevicesList(); },
      selectDevice: (id) => { this.selectedDeviceId = id; this.saveState(); },
      setDevicePolicy: (dev, { readOnly, confirmWrites, newName }) => {
        const next = { ...(this.policyOverrides.get(dev.id) || {}), ...(readOnly !== undefined ? { readOnly } : {}), ...(confirmWrites !== undefined ? { confirmWrites } : {}), ...(newName ? { name: newName } : {}) };
        this.policyOverrides.set(dev.id, next);
        if (this.pairedDevices.has(dev.id)) this.pairedDevices.set(dev.id, { ...this.pairedDevices.get(dev.id), ...(next.readOnly !== undefined ? { readOnly: next.readOnly } : {}), ...(next.confirmWrites !== undefined ? { confirmWrites: next.confirmWrites } : {}), ...(next.name ? { name: next.name } : {}) });
        this.saveState();
        return { deviceId: dev.id, name: next.name || dev.name, readOnly: next.readOnly !== undefined ? Boolean(next.readOnly) : Boolean(dev.readOnly), confirmWrites: next.confirmWrites !== undefined ? Boolean(next.confirmWrites) : Boolean(dev.confirmWrites), online: dev.online };
      },
      pingDevice: (dev) => this.pingDevice(dev),
      getCachedManifest: (id) => { const c = this.toolManifests.get(id); return c && c.expiresAt > Date.now() ? c.tools : null; },
      setCachedManifest: (id, tools) => { this.toolManifests.set(id, { tools, expiresAt: Date.now() + 60000 }); },
      forwardToDevice: (dev, reqSpec) => this.routeToDevice(dev, reqSpec),
      recordAudit: (e) => this.recordAudit(e),
      listAudit: (n) => this.listAudit(n),
      buildStatusResource: ({ devices, actor, authMeta }) => ({
        ok: true, hubMode: "tailscale-mesh", workerVersion: this.version, protocol: HUB_PROTOCOL_VERSION,
        authMode: authMeta?.transport || "loopback", verified: Boolean(authMeta?.verified), actor,
        tailscaleRunning: Boolean(this.lastTailscaleStatus?.running), magicDnsSuffix: this.lastTailscaleStatus?.magicDnsSuffix || "",
        onlineCount: devices.filter((d) => d.online).length, pairedCount: devices.length, selectedDeviceId: devices.find((d) => d.selected)?.id || null
      })
    });
    this.loadState();
  }

  async destroy() { if (this.directAgent) { try { await this.directAgent.close(); } catch {} this.directAgent = null; } }

  loadState() {
    if (!this.statePath) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.statePath, "utf8"));
      if (typeof raw.selectedDeviceId === "string") this.selectedDeviceId = raw.selectedDeviceId;
      for (const [id, ov] of Object.entries(raw.policyOverrides || {})) if (ov && typeof ov === "object") this.policyOverrides.set(id, { ...ov });
      for (const [id, dev] of Object.entries(raw.pairedDevices || {})) if (dev && typeof dev === "object" && dev.id && dev.hash) this.pairedDevices.set(id, dev);
    } catch {}
  }

  saveState() {
    if (!this.statePath) return;
    try {
      writeFileAtomic(this.statePath, JSON.stringify({ selectedDeviceId: this.selectedDeviceId, policyOverrides: Object.fromEntries(this.policyOverrides), pairedDevices: Object.fromEntries(this.pairedDevices) }, null, 2), { mode: 0o600 });
    } catch (err) { this.log("warn", "Failed to save hub state: " + (err?.message || err)); }
  }

  recordAudit(raw) {
    this.audits.unshift(normalizeAuditEntry(raw, "local-owner"));
    if (this.audits.length > 500) this.audits.length = 500;
  }
  listAudit(limit = 20) { return this.audits.slice(0, Math.min(50, Math.max(1, Number(limit) || 20))); }
  peerAuthHeaders() { return this.peerToken ? { accept: "application/json", authorization: `Bearer ${this.peerToken}` } : { accept: "application/json" }; }

  async probeNodeInfo(baseUrl, transportLabel) {
    const started = Date.now(), base = baseUrl.replace(/\/+$/, "");
    try {
      const res = await this.fetcher(`${base}/pcc/node-info`, { method: "GET", headers: this.peerAuthHeaders(), signal: AbortSignal.timeout(this.probeTimeoutMs) });
      if (!res.ok) return { ok: false, status: res.status, rttMs: Date.now() - started };
      const body = await res.json();
      if (body?.ok !== true || body?.kind !== "private-desktop-mcp-node") return { ok: false, status: res.status, rttMs: Date.now() - started };
      return { ok: true, rttMs: Date.now() - started, transport: transportLabel, baseUrl: base, mcpUrl: `${base}/mcp`, info: body };
    } catch (e) { return { ok: false, error: e?.message || "Probe failed", rttMs: Date.now() - started }; }
  }

  async probeTailscalePeer(peer) {
    const dnsName = stripTrailingDot(peer.dnsName || ""), ipv4 = String(peer.ipv4 || "").trim();
    const httpsCand = dnsName ? { baseUrl: `https://${dnsName}${this.tsHttpsPort === 443 ? "" : `:${this.tsHttpsPort}`}`, transport: "tailscale-https" } : null;
    const directCand = ipv4 && isTailscaleIp(ipv4) ? { baseUrl: `http://${ipv4}:${this.tsDirectPort}`, transport: "tailscale-direct" } : null;
    for (const c of (this.preferDirect ? [directCand, httpsCand] : [httpsCand, directCand]).filter(Boolean)) {
      const probe = await this.probeNodeInfo(c.baseUrl, c.transport);
      if (probe.ok) return { peer, probe };
    }
    return null;
  }

  isPeerEligibleForDiscovery(peer) {
    return Boolean(peer?.online) && (this.allowAllTailnetPeers || peer.isSameUser || (this.peerTags.size > 0 && Array.isArray(peer.tags) && peer.tags.some((t) => this.peerTags.has(String(t).toLowerCase()))));
  }

  async refreshDiscovery({ force = false } = {}) {
    if (!force && Date.now() - this.lastDiscoveryAt < DISCOVERY_DEBOUNCE_MS) return;
    if (this.discoveryPromise) return this.discoveryPromise;
    this.discoveryPromise = (async () => {
      const next = new Map();
      const mkRec = (id, name, extra, info, probe, source) => {
        const ctx = sanitizeContext(info?.context);
        const pubKey = sanitizePublicKey(info?.e2eePublicKey);
        return {
          id, name, ...extra, platform: sanitizeShort(info?.platform || extra.platform || "unknown", 24),
          arch: sanitizeShort(info?.arch || "", 16), cliVersion: sanitizeShort(info?.cliVersion || "", 24),
          clientMode: sanitizeShort(info?.mode || "FULL", 24), gatewayReady: Boolean(info?.gatewayReady),
          uptimeMs: Number(info?.uptimeMs) || 0, transport: probe.transport, endpointBase: probe.baseUrl, mcpUrl: probe.mcpUrl,
          online: true, lastSeen: new Date().toISOString(), ...(ctx ? { context: ctx } : {}), ...(pubKey ? { e2eePublicKey: pubKey } : {}), source
        };
      };
      if (this.discoverTailscale) {
        try {
          const tsStatus = await this.getTailscaleStatusFn();
          this.lastTailscaleStatus = tsStatus;
          if (tsStatus?.running) {
            const cands = (tsStatus.peers || []).filter((p) => this.isPeerEligibleForDiscovery(p));
            if (this.includeSelfPeer && tsStatus.self) cands.unshift({ ...tsStatus.self, online: true, isSameUser: true });
            for (const hit of await runPool(cands, PROBE_CONCURRENCY, (p) => this.probeTailscalePeer(p))) {
              if (!hit) continue;
              const { peer, probe } = hit, id = sanitizeDeviceId(probe.info.nodeId || `ts:${peer.id || peer.dnsName || peer.ipv4}`, 64);
              next.set(id, mkRec(id, sanitizeLabel(probe.info.name || peer.hostName, "TailscalePC", 40), {
                hostName: peer.hostName || probe.info.tailscale?.hostName || "", dnsName: peer.dnsName || probe.info.tailscale?.dnsName || "",
                ipv4: peer.ipv4 || probe.info.tailscale?.ipv4 || "", platform: peer.os || "unknown"
              }, probe.info, probe, "tailscale-discovery"));
            }
          }
        } catch (err) { this.log("warn", "Tailscale peer discovery error: " + (err?.message || err)); }
      }
      if (this.staticPeers.length > 0) {
        for (const { spec, probe } of await runPool(this.staticPeers, PROBE_CONCURRENCY, async (spec) => ({ spec, probe: await this.probeNodeInfo(spec.baseUrl, spec.transport) }))) {
          if (probe.ok) {
            const id = sanitizeDeviceId(probe.info.nodeId || spec.id, 64);
            next.set(id, mkRec(id, sanitizeLabel(spec.hasExplicitName ? spec.name : probe.info.name || spec.name, "Peer", 40), { hostName: spec.hostName, dnsName: spec.dnsName || probe.info.tailscale?.dnsName || "", ipv4: spec.ipv4 || probe.info.tailscale?.ipv4 || "" }, probe.info, { ...probe, transport: spec.transport, baseUrl: spec.baseUrl, mcpUrl: spec.mcpUrl }, "static-peer"));
          } else {
            next.set(spec.id, { id: spec.id, name: spec.name, hostName: spec.hostName, dnsName: spec.dnsName, ipv4: spec.ipv4, platform: "unknown", arch: "", cliVersion: "", clientMode: "FULL", gatewayReady: false, uptimeMs: 0, transport: spec.transport, endpointBase: spec.baseUrl, mcpUrl: spec.mcpUrl, online: false, lastSeen: null, source: "static-peer" });
          }
        }
      }
      for (const [id, prev] of this.discoveredDevices) if (!next.has(id) && prev.source === "tailscale-discovery") next.set(id, { ...prev, online: false, gatewayReady: false });
      this.discoveredDevices = next;
      this.lastDiscoveryAt = Date.now();
    })();
    try { await this.discoveryPromise; } finally { this.discoveryPromise = null; }
  }

  getDevicesList() {
    const out = [], seen = new Set();
    const push = (dev) => {
      if (seen.has(dev.id)) return;
      seen.add(dev.id);
      const ov = this.policyOverrides.get(dev.id) || {};
      out.push({ ...dev, name: ov.name || dev.name, readOnly: ov.readOnly !== undefined ? Boolean(ov.readOnly) : Boolean(dev.readOnly), ...(ov.confirmWrites !== undefined ? (ov.confirmWrites ? { confirmWrites: true } : {}) : dev.confirmWrites ? { confirmWrites: true } : {}), selected: this.selectedDeviceId === dev.id });
    };
    if (this.localDevice) {
      push({ id: this.localDevice.id || "local", name: this.localDevice.name || "Local", hostName: this.localDevice.hostName || "", dnsName: this.localDevice.dnsName || "", ipv4: this.localDevice.ipv4 || "127.0.0.1", platform: this.localDevice.platform || process.platform, arch: this.localDevice.arch || process.arch, cliVersion: this.version, clientMode: this.localDevice.mode || "FULL", readOnly: false, transport: "local", online: Boolean(this.localDevice.isGatewayHealthy?.()), lastSeen: new Date().toISOString(), source: "local" });
    }
    for (const dev of this.discoveredDevices.values()) push({ ...dev, readOnly: false });
    for (const d of this.pairedDevices.values()) {
      const conn = this.wsConnections.get(d.id), online = Boolean(conn && conn.ws.readyState === WebSocket.OPEN), context = online ? this.deviceContexts.get(d.id) || null : null, pubKey = online ? this.devicePublicKeys.get(d.id) || "" : "";
      push({ id: d.id, name: d.name, approvedAt: d.approvedAt, lastSeen: online ? new Date().toISOString() : d.lastSeen || d.approvedAt, platform: conn?.meta?.platform || d.platform || "unknown", arch: conn?.meta?.arch || d.arch || "", cliVersion: conn?.meta?.cliVersion || d.cliVersion || "", clientMode: conn?.meta?.clientMode || d.clientMode || "FULL", readOnly: Boolean(d.readOnly), transport: "relay-ws", online, ...(context ? { context } : {}), ...(pubKey ? { e2eePublicKey: pubKey } : {}), source: "ws-relay" });
    }
    if (!this.selectedDeviceId && this.defaultDevice) {
      const r = resolveDeviceFromList(out, this.defaultDevice);
      if (r.device) { this.selectedDeviceId = r.device.id; for (const item of out) item.selected = item.id === this.selectedDeviceId; }
    }
    return out;
  }

  async ensureUpstreamSession(device, requestedProtocolVersion = SUPPORTED_PROTOCOL_VERSIONS[0], signal = null) {
    const existing = this.upstreamSessions.get(device.id);
    if (existing?.sessionId) return existing;
    if (this.sessionInitPromises.has(device.id)) return this.sessionInitPromises.get(device.id);
    const protocolVersion = negotiateProtocolVersion(requestedProtocolVersion);
    const initTask = (async () => {
      const headers = { "content-type": "application/json", accept: "application/json, text/event-stream", ...this.peerAuthHeaders() };
      const initRes = await this.fetcher(device.mcpUrl, {
        method: "POST", headers, signal: signal || AbortSignal.timeout(15000),
        body: JSON.stringify({ jsonrpc: "2.0", id: `hub-init-${crypto.randomUUID()}`, method: "initialize", params: { protocolVersion, capabilities: {}, clientInfo: { name: "private-desktop-mcp-tailscale-hub", version: this.version } } })
      });
      if (!initRes.ok) return { sessionId: "", protocolVersion };
      const sessionId = initRes.headers.get("mcp-session-id") || "", negotiated = initRes.headers.get("mcp-protocol-version") || protocolVersion;
      try { await initRes.text(); } catch {}
      if (sessionId) {
        try { await this.fetcher(device.mcpUrl, { method: "POST", headers: { ...headers, "mcp-session-id": sessionId, "mcp-protocol-version": negotiated }, body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }), signal: AbortSignal.timeout(5000) }); } catch {}
        const session = { sessionId, protocolVersion: negotiated };
        this.upstreamSessions.set(device.id, session);
        return session;
      }
      return { sessionId: "", protocolVersion: negotiated };
    })();
    this.sessionInitPromises.set(device.id, initTask);
    try { return await initTask; } finally { this.sessionInitPromises.delete(device.id); }
  }

  async forwardToHttpPeer(device, { method, headers, body, mcpMethod, signal }) {
    const sendOnce = async (sessionId, protocolVersion) => {
      const outHeaders = { accept: headers["accept"] || "application/json, text/event-stream", ...this.peerAuthHeaders() };
      if (headers["content-type"]) outHeaders["content-type"] = headers["content-type"];
      else if (method === "POST") outHeaders["content-type"] = "application/json";
      if (sessionId) outHeaders["mcp-session-id"] = sessionId;
      if (protocolVersion || headers["mcp-protocol-version"]) outHeaders["mcp-protocol-version"] = protocolVersion || headers["mcp-protocol-version"];
      if (headers["last-event-id"]) outHeaders["last-event-id"] = headers["last-event-id"];
      if (headers["x-pcc-e2ee"]) outHeaders["x-pcc-e2ee"] = headers["x-pcc-e2ee"];
      if (headers["x-pcc-stream"]) outHeaders["x-pcc-stream"] = headers["x-pcc-stream"];
      const ac = new AbortController(), timer = setTimeout(() => ac.abort(new Error("Upstream peer timeout")), this.upstreamTimeoutMs);
      const onAbort = () => ac.abort(new Error("Client aborted"));
      if (signal) { if (signal.aborted) { clearTimeout(timer); onAbort(); } else signal.addEventListener("abort", onAbort, { once: true }); }
      try {
        const r = await this.fetcher(device.mcpUrl, { method, headers: outHeaders, signal: ac.signal, ...(!["DELETE", "GET", "HEAD"].includes(method) ? { body } : {}) });
        const text = [202, 204].includes(r.status) ? "" : await r.text(), resHeaders = {};
        for (const k of ["content-type", "mcp-session-id", "mcp-protocol-version", "x-pcc-e2ee"]) if (r.headers.has(k)) resHeaders[k] = r.headers.get(k);
        return { status: r.status, headers: resHeaders, body: text };
      } catch (err) {
        const reason = ac.signal.reason?.message || err?.message || "Peer unreachable";
        return { status: ac.signal.aborted && /client/i.test(reason) ? 499 : 502, headers: { "content-type": "application/json" }, body: JSON.stringify({ error: "Tailscale peer error", message: String(reason).slice(0, 180) }) };
      } finally { clearTimeout(timer); if (signal) { try { signal.removeEventListener("abort", onAbort); } catch {} } }
    };
    if (mcpMethod === "initialize") {
      const res = await sendOnce("", headers["mcp-protocol-version"] || "");
      if (res.headers["mcp-session-id"]) this.upstreamSessions.set(device.id, { sessionId: res.headers["mcp-session-id"], protocolVersion: res.headers["mcp-protocol-version"] || SUPPORTED_PROTOCOL_VERSIONS[0] });
      return res;
    }
    if (method === "DELETE") {
      const existing = this.upstreamSessions.get(device.id);
      this.upstreamSessions.delete(device.id);
      return existing?.sessionId ? sendOnce(existing.sessionId, existing.protocolVersion) : { status: 204, headers: {}, body: "" };
    }
    const session = await this.ensureUpstreamSession(device, headers["mcp-protocol-version"], signal);
    let res = await sendOnce(session.sessionId, session.protocolVersion);
    if ((res.status === 400 || res.status === 404) && session.sessionId) {
      this.upstreamSessions.delete(device.id);
      const refreshed = await this.ensureUpstreamSession(device, headers["mcp-protocol-version"], signal);
      if (refreshed.sessionId) res = await sendOnce(refreshed.sessionId, refreshed.protocolVersion);
    } else if (res.status === 502) this.upstreamSessions.delete(device.id);
    return res;
  }

  routeToDevice(device, { method, headers, body, mcpMethod, signal, allowStream = false }) {
    if (device.source === "local" && this.localDevice?.localBridge) {
      return this.localDevice.localBridge.forwardRequest({ id: crypto.randomUUID(), method, headers, body, signal, timeoutMs: this.upstreamTimeoutMs, sourceLabel: "hub-local" });
    }
    if (device.mcpUrl) return this.forwardToHttpPeer(device, { method, headers, body, mcpMethod, signal });
    const conn = this.wsConnections.get(device.id);
    return conn && conn.ws.readyState === WebSocket.OPEN
      ? this.wsChannel.request(conn.ws, { method, headers, body, signal, timeoutMs: this.upstreamTimeoutMs, allowStream })
      : Promise.resolve({ status: 503, headers: { "content-type": "application/json" }, body: '{"error":"Device offline"}' });
  }

  async pingDevice(device) {
    const started = Date.now();
    if (device.source === "local" && this.localDevice) {
      const ready = Boolean(this.localDevice.isGatewayHealthy?.());
      return { ok: ready, deviceId: device.id, transport: "local", rttMs: Date.now() - started, gatewayReady: ready, mode: this.localDevice.mode || "FULL", cliVersion: this.version };
    }
    if (device.endpointBase) {
      const p = await this.probeNodeInfo(device.endpointBase, device.transport);
      return p.ok
        ? { ok: true, deviceId: device.id, transport: device.transport, rttMs: p.rttMs, gatewayReady: Boolean(p.info.gatewayReady), uptimeMs: p.info.uptimeMs || 0, mode: p.info.mode || "FULL", cliVersion: p.info.cliVersion || "" }
        : { ok: false, deviceId: device.id, transport: device.transport, rttMs: p.rttMs, error: p.error || `HTTP ${p.status || 0}` };
    }
    const conn = this.wsConnections.get(device.id);
    return conn && conn.ws.readyState === WebSocket.OPEN ? this.wsChannel.ping(conn.ws, device.id, { transport: "relay-ws" }) : { ok: false, deviceId: device.id, transport: "relay-ws", error: "Device offline", rttMs: 0 };
  }

  handleMcpRequest({ method, headers = {}, body = "", actor = "local-owner", authMeta = {}, signal = null }) {
    const normHeaders = Object.fromEntries(Object.entries(headers || {}).map(([k, v]) => [k.toLowerCase(), Array.isArray(v) ? v.join(", ") : String(v ?? "")]));
    return this.core.handleMcp({ method, headers: normHeaders, body, actor, verified: Boolean(authMeta?.verified), authMeta, signal });
  }

  handlePairStart(bodyObj, approvalBaseUrl) {
    const name = sanitizeLabel(bodyObj?.name, "Desktop", 40), now = Date.now();
    for (const [k, v] of this.pendingPairs) if (v.expires < now) this.pendingPairs.delete(k);
    if (this.pendingPairs.size > 20) return { status: 429, body: { error: "Too many pending devices" } };
    const id = crypto.randomUUID(), proof = randomHex(32), code = randomHex(5).toUpperCase();
    this.pendingPairs.set(id, { id, proof, code, name, expires: now + 3600000, approved: false });
    return { status: 200, body: { pairId: id, proof, code, approvalUrl: `${approvalBaseUrl}/admin/devices`, expiresIn: 3600 } };
  }

  handlePairPoll(bodyObj) {
    const r = this.pendingPairs.get(String(bodyObj?.pairId || ""));
    if (!r || !constantTimeEqual(r.proof, String(bodyObj?.proof || "")) || r.expires < Date.now()) return { status: 404, body: { error: "Pairing expired" } };
    if (!r.approved) return { status: 200, body: { status: "pending" } };
    this.pendingPairs.delete(r.id);
    return { status: 200, body: { status: "approved", deviceId: r.deviceId, token: r.token } };
  }

  approvePair(pairId) {
    const p = this.pendingPairs.get(String(pairId || ""));
    if (!p || p.expires < Date.now() || p.approved) return false;
    const deviceId = crypto.randomUUID(), token = randomHex(32);
    this.pairedDevices.set(deviceId, { id: deviceId, name: p.name, hash: sha256Hex(token), approvedAt: new Date().toISOString(), readOnly: false });
    this.pendingPairs.set(p.id, { ...p, approved: true, deviceId, token, expires: Date.now() + 600000 });
    this.saveState();
    return true;
  }

  authenticateWsDevice(headers) {
    const id = String(headers["x-device-id"] || ""), auth = String(headers["authorization"] || "");
    if (!id || !/^Bearer [a-f0-9]{64}$/.test(auth)) return null;
    const dev = this.pairedDevices.get(id);
    return dev && constantTimeEqual(dev.hash, sha256Hex(auth.slice(7))) ? dev : null;
  }

  attachWsDevice(ws, device, headers) {
    const prev = this.wsConnections.get(device.id);
    if (prev && prev.ws !== ws) { try { prev.ws.close(1000, "Reconnected"); } catch {} }
    const nowIso = new Date().toISOString();
    const meta = { deviceId: device.id, name: device.name, platform: sanitizeShort(headers["x-device-platform"] || device.platform || "unknown", 24), arch: sanitizeShort(headers["x-device-arch"] || device.arch || "", 16), cliVersion: sanitizeShort(headers["x-device-version"] || device.cliVersion || "", 24), clientMode: sanitizeShort(headers["x-device-mode"] || device.clientMode || "FULL", 24), connectedAt: nowIso };
    this.pairedDevices.set(device.id, { ...device, ...meta, lastSeen: nowIso });
    this.saveState();
    this.wsConnections.set(device.id, { ws, meta });
    ws.on("message", (raw) => { this.wsChannel.handleMessage(ws, raw, device.id); });
    const onDisconnect = () => {
      if (this.wsConnections.get(device.id)?.ws === ws) { this.wsConnections.delete(device.id); this.toolManifests.delete(device.id); this.deviceContexts.delete(device.id); this.devicePublicKeys.delete(device.id); }
      this.wsChannel.handleDisconnect(ws);
    };
    ws.on("close", onDisconnect); ws.on("error", onDisconnect);
  }

  renderDashboardHtml(actor, authMode) {
    return renderAdminDashboard({
      title: "Private Desktop MCP · Tailnet Hub", heading: "Private Desktop MCP · Tailnet Mesh Hub", version: this.version,
      bannerHtml: `<p class="banner ok">认证模式：${esc(authMode)} · 当前身份：${esc(actor)}</p>`,
      pendingHeading: "待批准（WebSocket 中继设备）", pendingEmpty: "暂无待批准的 WebSocket 设备（Tailscale Serve 节点会自动发现，无需配对）",
      pending: [...this.pendingPairs.values()], devicesHeading: "在线与已知设备（Tailscale 自动发现 + 中继）",
      devicesEmpty: "暂无已发现或已配对的设备", devices: this.getDevicesList(), audits: this.listAudit(30),
      showTransportBadge: true, canRevoke: (x) => x.source === "ws-relay"
    });
  }
}

export async function startTailnetMeshHubServer({
  hub = null, hubOptions = {}, port = DEFAULT_HUB_PORT, exposeTailscale = false, tsStatus = null,
  preferDirect = false, tsHttpsPort = DEFAULT_TAILSCALE_HTTPS_PORT, tsDirectPort = DEFAULT_TAILSCALE_DIRECT_PORT,
  allowedUsers = [], allowedTags = [], sharedToken = "", maxRequestBytes = DEFAULT_MAX_REQUEST_BYTES,
  whoisFn = null, spawnServeFn = spawnTailscaleServe, skipServeSpawn = false, log = logLine
} = {}) {
  const meshHub = hub || new TailnetMeshHub(hubOptions);
  let mode = "loopback", bindHost = "127.0.0.1", listenPort = port, effectiveTsStatus = tsStatus;
  if (exposeTailscale) {
    effectiveTsStatus = effectiveTsStatus || getTailscaleStatus();
    if (!effectiveTsStatus?.running || !effectiveTsStatus?.self) throw new Error("Tailscale is not running; cannot start Hub with --expose-tailscale.");
    const urls = buildTailscaleNodeUrls(effectiveTsStatus, { httpsPort: tsHttpsPort, directPort: tsDirectPort });
    mode = !preferDirect && urls.httpsEnabled ? "serve" : "direct";
    bindHost = mode === "serve" ? "127.0.0.1" : effectiveTsStatus.self.ipv4;
    listenPort = mode === "serve" ? port : tsDirectPort;
  }

  const resolvedWhois = exposeTailscale ? whoisFn || createWhoIsResolver({ bin: effectiveTsStatus?.bin || "tailscale" }) : null;
  let actualPort = listenPort, allowedHosts = [], endpointBase = "", serveHandle = null;

  const authorizeOwner = async (req, { allowSameOrigin = false } = {}) => {
    if (exposeTailscale) {
      return authorizeTailscaleRequest({ mode, headers: req.headers, remoteAddress: req.socket?.remoteAddress || "", selfStatus: effectiveTsStatus, allowedUsers, allowedTags, sharedToken, allowedHosts, allowSameOrigin, whoisFn: resolvedWhois });
    }
    if (!isLoopbackIp(req.socket?.remoteAddress || "")) return { ok: false, status: 403, error: "Forbidden: local hub accepts loopback connections only" };
    const host = String(req.headers.host || "").trim().toLowerCase();
    if (!allowedHosts.includes(host)) return { ok: false, status: 403, error: "Forbidden: invalid Host header" };
    if (req.headers.origin) {
      if (!allowSameOrigin) return { ok: false, status: 403, error: "Forbidden: browser Origin not allowed on local hub" };
      let originHost = "";
      try { originHost = new URL(req.headers.origin).host.toLowerCase(); } catch {}
      if (!originHost || originHost !== host) return { ok: false, status: 403, error: "Forbidden: cross-origin admin POST rejected" };
    }
    if (sharedToken) {
      const auth = String(req.headers.authorization || "");
      if (!auth.startsWith("Bearer ") || !constantTimeEqual(auth.slice(7), sharedToken)) return { ok: false, status: 401, error: "Unauthorized: invalid hub bearer token" };
    }
    return { ok: true, verified: true, transport: "loopback", actor: "local-owner" };
  };

  const validateRelayTransportBoundary = (req) => {
    const remote = req.socket?.remoteAddress || "", host = String(req.headers.host || "").trim().toLowerCase();
    if (req.headers.origin) return { ok: false, status: 403, error: "Forbidden: browser Origin not allowed on relay endpoints" };
    if (allowedHosts.length > 0 && !allowedHosts.includes(host)) return { ok: false, status: 403, error: "Forbidden: invalid Host header" };
    if (mode === "direct" ? !isTailscaleIp(remote) : !isLoopbackIp(remote)) {
      return { ok: false, status: 403, error: mode === "direct" ? "Forbidden: relay endpoint requires Tailscale source IP" : "Forbidden: relay endpoint requires loopback transport" };
    }
    return { ok: true };
  };
  const authorizeRelayRequest = async (req) => {
    const boundary = validateRelayTransportBoundary(req);
    if (!boundary.ok) return boundary;
    const auth = await authorizeOwner(req);
    return auth.ok ? { ...auth, transport: auth.transport || "loopback" } : auth;
  };

  const wss = new WebSocketServer({ noServer: true });
  const server = http.createServer(async (req, res) => {
    const pathname = parseRequestPathname(req.url);
    if (!pathname) { sendJson(res, 400, { error: "Malformed request URL" }); return; }
    const method = req.method || "GET";
    try {
      if ((pathname === "/relay/status" && method === "GET") || ((pathname === "/relay/pair/start" || pathname === "/relay/pair/poll") && method === "POST")) {
        const auth = await authorizeRelayRequest(req);
        if (!auth.ok) { sendJson(res, auth.status, { error: auth.error }); return; }
        if (pathname === "/relay/status") {
          sendJson(res, 200, { ok: true, kind: "tailscale-mesh-hub", version: meshHub.version, protocol: HUB_PROTOCOL_VERSION, features: ["tailscale-discovery", "heartbeat", "meta-tools", "device-targeting", "cancel", "audit", "readonly-lock", "agent-native-discovery", "mcp-resources", "mcp-prompts", "self-healing-errors", "relay-batch"] });
          return;
        }
        const bodyObj = JSON.parse((await readIncomingBody(req, 65536)) || "{}");
        const out = pathname === "/relay/pair/start" ? meshHub.handlePairStart(bodyObj, endpointBase) : meshHub.handlePairPoll(bodyObj);
        sendJson(res, out.status, out.body);
        return;
      }

      const isAdmin = pathname.startsWith("/admin/");
      const auth = await authorizeOwner(req, { allowSameOrigin: isAdmin && method === "POST" });
      if (!auth.ok) { sendJson(res, auth.status || 403, { error: auth.error }); return; }

      if (pathname === "/healthz" && method === "GET") {
        const devices = meshHub.getDevicesList();
        sendJson(res, 200, { ok: true, kind: "tailscale-mesh-hub", mode, onlineCount: devices.filter((d) => d.online).length, deviceCount: devices.length });
        return;
      }
      if (pathname === "/mcp") {
        await serveMcpEndpoint(req, res, {
          method, maxRequestBytes,
          handler: ({ body, signal }) => meshHub.handleMcpRequest({ method, headers: req.headers, body, actor: auth.actor, authMeta: auth, signal })
        });
        return;
      }
      if (pathname === "/admin/devices" && method === "GET") {
        await meshHub.refreshDiscovery();
        sendHtml(res, 200, meshHub.renderDashboardHtml(auth.actor, auth.transport));
        return;
      }
      if (isAdmin && method === "POST") {
        const raw = await readIncomingBody(req, 65536);
        const params = String(req.headers["content-type"] || "").includes("form-urlencoded") ? Object.fromEntries(new URLSearchParams(raw)) : JSON.parse(raw || "{}");
        const id = String(params.id || "");
        if (pathname === "/admin/approve") { if (!meshHub.approvePair(id)) { res.writeHead(400).end("Expired"); return; } }
        else if (pathname === "/admin/revoke") {
          meshHub.pairedDevices.delete(id);
          if (meshHub.selectedDeviceId === id) meshHub.selectedDeviceId = "";
          try { meshHub.wsConnections.get(id)?.ws.close(1008, "Revoked"); } catch {}
          meshHub.saveState();
        } else {
          const current = meshHub.getDevicesList().find((d) => d.id === id);
          if (!current) { res.writeHead(404).end("Unknown"); return; }
          if (pathname === "/admin/select") meshHub.selectedDeviceId = id;
          else if (pathname === "/admin/readonly") meshHub.policyOverrides.set(id, { ...(meshHub.policyOverrides.get(id) || {}), readOnly: !current.readOnly });
          else if (pathname === "/admin/rename") meshHub.policyOverrides.set(id, { ...(meshHub.policyOverrides.get(id) || {}), name: sanitizeLabel(params.name, current.name || "Device", 40) });
          else { sendJson(res, 404, { error: "Not found" }); return; }
          meshHub.saveState();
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
    const pathname = parseRequestPathname(req.url);
    if (!pathname) { socket.write("HTTP/1.1 400 Bad Request\r\n\r\n"); socket.destroy(); return; }
    if (pathname !== "/relay/ws") { socket.write("HTTP/1.1 404 Not Found\r\n\r\n"); socket.destroy(); return; }
    if (!validateRelayTransportBoundary(req).ok) { socket.write("HTTP/1.1 403 Forbidden\r\n\r\n"); socket.destroy(); return; }
    const dev = meshHub.authenticateWsDevice(req.headers);
    if (!dev) { socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n"); socket.destroy(); return; }
    wss.handleUpgrade(req, socket, head, (ws) => meshHub.attachWsDevice(ws, dev, req.headers));
  });

  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(listenPort, bindHost, () => { server.off("error", reject); resolve(); }); });
  const addr = server.address();
  actualPort = typeof addr === "object" && addr ? addr.port : listenPort;

  if (exposeTailscale && effectiveTsStatus?.self) {
    allowedHosts = buildAllowedTailscaleHosts({ mode, bindHost, actualPort, httpsPort: tsHttpsPort, self: effectiveTsStatus.self });
    const urls = buildTailscaleNodeUrls(effectiveTsStatus, { httpsPort: tsHttpsPort, directPort: tsDirectPort });
    endpointBase = mode === "serve" ? urls.httpsBase || `http://127.0.0.1:${actualPort}` : `http://${bindHost}:${actualPort}`;
    if (mode === "serve" && !skipServeSpawn) {
      serveHandle = await startServeWithCheck({ bin: effectiveTsStatus.bin || "tailscale", localPort: actualPort, httpsPort: tsHttpsPort, spawnServeFn, onLog: log, onServerClose: () => new Promise((r) => server.close(() => r())) });
    }
  } else {
    endpointBase = `http://127.0.0.1:${actualPort}`;
    allowedHosts = [`127.0.0.1:${actualPort}`, `localhost:${actualPort}`, `[::1]:${actualPort}`];
  }

  await meshHub.refreshDiscovery({ force: true });
  return {
    hub: meshHub, server, mode, bindHost, port: actualPort, endpointBase,
    endpointUrl: `${endpointBase}/mcp`, adminUrl: `${endpointBase}/admin/devices`,
    close: async () => {
      try { serveHandle?.stop(); } catch {}
      for (const { ws } of meshHub.wsConnections.values()) { try { ws.close(1001, "Hub shutting down"); } catch {} }
      try { wss.close(); } catch {}
      await new Promise((r) => { try { server.close(() => r()); } catch { r(); } });
      await meshHub.destroy();
    }
  };
}
