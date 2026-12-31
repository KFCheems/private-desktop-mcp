import { authenticateOwnerRequest } from "./auth.mjs";
import {
  HUB_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, RELAY_META_TOOLS, RELAY_RESOURCES, RELAY_PROMPTS,
  escHtml as esc, jsonResponse as json, constantTimeEqual, sanitizeLabel, sanitizeShort,
  normalizeAuditEntry, createWsRpcChannel, createMcpHubCore, renderAdminDashboard
} from "../core/mcp-hub.mjs";

export const WORKER_VERSION = "2.0.0";
export { SUPPORTED_PROTOCOL_VERSIONS, RELAY_META_TOOLS, RELAY_RESOURCES, RELAY_PROMPTS };

const DEFAULT_SHARED_HOSTS = ["private-desktop-device-relay.ljx2043979076.workers.dev"];
const DEFAULT_OWNER_HOSTS = ["mcp.qqking.top"];
const DEFAULT_RELAY_HOSTS = ["relay.qqking.top"];
const OWNER_PATHS = new Set(["/mcp", "/admin/devices", "/admin/approve", "/admin/select", "/admin/revoke", "/admin/revoke-all", "/admin/rename", "/admin/readonly"]);
const RELAY_PATHS = new Set(["/relay/status", "/relay/pair/start", "/relay/pair/poll", "/relay/ws", "/relay/diagnostic"]);
const MAX_MCP_BYTES = 8 * 1024 * 1024; // 8 MiB streaming-guarded (chunked over WS in 256 KiB frames)

const html = (s) => new Response(s, { headers: { "content-type": "text/html;charset=utf-8", "cache-control": "no-store", "content-security-policy": "default-src 'none';style-src 'unsafe-inline';form-action 'self';frame-ancestors 'none'" } });
const hex = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256Hex = async (s) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))].map((x) => x.toString(16).padStart(2, "0")).join("");
const parseHostList = (raw, fallback) => raw === undefined || raw === null || String(raw).trim() === "" ? fallback : String(raw).split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);

async function readLimitedBytes(req, maxBytes) {
  const tooLarge = () => { const e = new Error("Too large"); e.statusCode = 413; return e; };
  if (Number(req.headers.get("content-length") || 0) > maxBytes) throw tooLarge();
  if (!req.body || typeof req.body.getReader !== "function") {
    const buf = new Uint8Array(await req.arrayBuffer());
    if (buf.byteLength > maxBytes) throw tooLarge();
    return buf;
  }
  const reader = req.body.getReader(), chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const c = value instanceof Uint8Array ? value : new Uint8Array(value);
      if ((total += c.byteLength) > maxBytes) { try { await reader.cancel(); } catch {} throw tooLarge(); }
      chunks.push(c);
    }
  } finally { try { reader.releaseLock(); } catch {} }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.byteLength; }
  return out;
}
const readLimitedText = async (req, maxBytes) => new TextDecoder().decode(await readLimitedBytes(req, maxBytes));
const readBody = async (req) => {
  const s = await readLimitedText(req, 131072);
  return req.headers.get("content-type")?.includes("form-urlencoded") ? Object.fromEntries(new URLSearchParams(s)) : JSON.parse(s || "{}");
};

export function classifyRoute(url, env = {}) {
  const u = new URL(url), h = u.hostname.toLowerCase(), p = u.pathname;
  const isShared = parseHostList(env.SHARED_HOSTS, DEFAULT_SHARED_HOSTS).includes(h);
  return {
    hostname: h, pathname: p,
    isOwner: (parseHostList(env.ALLOWED_OWNER_HOSTS, DEFAULT_OWNER_HOSTS).includes(h) || isShared) && OWNER_PATHS.has(p),
    isRelay: (parseHostList(env.ALLOWED_RELAY_HOSTS, DEFAULT_RELAY_HOSTS).includes(h) || isShared) && RELAY_PATHS.has(p)
  };
}

export default {
  async fetch(req, env = {}, ctx = null) {
    let route;
    try { route = classifyRoute(req.url, env); } catch { return new Response("Bad request", { status: 400 }); }
    const { hostname, pathname, isOwner, isRelay } = route;
    if (!isOwner && !isRelay) return new Response("No route", { status: 404 });

    let forwardedReq = req;
    if (isOwner) {
      const auth = await authenticateOwnerRequest(req, env, ctx);
      if (!auth.ok) return json({ error: auth.error }, auth.status || 403);
      if (pathname.startsWith("/admin/") && req.method === "POST") {
        let originHost = "";
        try { originHost = req.headers.get("origin") ? new URL(req.headers.get("origin")).hostname.toLowerCase() : ""; } catch {}
        if (!originHost || originHost !== hostname) return new Response("Origin rejected", { status: 403 });
      }
      const headers = new Headers(req.headers);
      headers.set("x-pcc-actor", auth.actor || "access-user");
      headers.set("x-pcc-verified", auth.verified ? "1" : "0");
      let bodyBytes;
      if (req.method !== "GET" && req.method !== "HEAD") {
        try { bodyBytes = await readLimitedBytes(req, MAX_MCP_BYTES); }
        catch (err) { if (err?.statusCode === 413) return new Response("Too large", { status: 413 }); throw err; }
      }
      forwardedReq = new Request(req.url, { method: req.method, headers, ...(req.signal ? { signal: req.signal } : {}), ...(bodyBytes !== undefined ? { body: bodyBytes } : {}) });
    }
    const hint = env.HUB_LOCATION_HINT || "apac";
    const hub = env.HUB.getByName
      ? env.HUB.getByName("owner-main", { locationHint: hint })
      : env.HUB.get(env.HUB.idFromName("owner-main"), { locationHint: hint });
    return hub.fetch(forwardedReq);
  }
};

export class DeviceHub {
  constructor(ctx, env = {}) {
    this.ctx = ctx; this.env = env;
    this.toolManifests = new Map(); this.deviceContexts = new Map();
    this.mcpSessionTargets = new Map();
    this.auditInitialized = false; this.auditFallback = [];
    if (typeof ctx?.setWebSocketAutoResponse === "function" && typeof WebSocketRequestResponsePair === "function") {
      try { ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong")); } catch {}
    }

    this.wsChannel = createWsRpcChannel({
      defaultTimeoutMs: 75000,
      onManifest: async (ws, deviceId, tools, machineCtx, e2eePublicKey) => {
        const prev = ws.deserializeAttachment?.() || {};
        const connKey = prev.connKey || deviceId;
        this.toolManifests.set(connKey, tools);
        this.toolManifests.set(deviceId, tools);
        try { await this.ctx.storage.put("manifest:" + deviceId, tools); } catch {}
        if (machineCtx || e2eePublicKey) {
          if (machineCtx) {
            this.deviceContexts.set(connKey, machineCtx);
            this.deviceContexts.set(deviceId, machineCtx);
          }
          try {
            ws.serializeAttachment?.({
              ...prev,
              ...(machineCtx ? { context: machineCtx } : {}),
              ...(e2eePublicKey ? { e2eePublicKey } : {})
            });
          } catch {}
        }
      }
    });
    this.inflight = this.wsChannel.inflight;
    this.pings = this.wsChannel.pings;

    this.core = createMcpHubCore({
      version: WORKER_VERSION, serverName: "private-desktop-mcp-relay", hubLabel: "Private Desktop MCP Relay",
      cacheHeaderName: "x-pcc-edge-cache",
      connectCommand: "npx --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp up",
      readOnlyBlockMessage: (d) => `Blocked by relay: device "${d.name || d.id}" is locked in read-only mode (call relay_set_device_policy or toggle at /admin/devices).`,
      offlineMessage: () => "Selected device offline; call relay_list_devices or check /admin/devices",
      noDeviceMessage: "No device online",
      multipleDevicesMessage: "Multiple devices online; call relay_select_device, pass _device, or select at /admin/devices",
      listDevices: () => this.list(),
      selectDevice: (id) => this.ctx.storage.put("selected", id),
      getSessionTarget: (mcpSessionId) => this.mcpSessionTargets.get(mcpSessionId) || "",
      setSessionTarget: (mcpSessionId, targetKey) => {
        if (!mcpSessionId) return;
        this.mcpSessionTargets.delete(mcpSessionId);
        this.mcpSessionTargets.set(mcpSessionId, targetKey);
        if (this.mcpSessionTargets.size > 500) {
          const oldest = this.mcpSessionTargets.keys().next().value;
          if (oldest) this.mcpSessionTargets.delete(oldest);
        }
      },
      setDevicePolicy: async (dev, { readOnly, newName }) => {
        const key = "device:" + dev.id, stored = await this.ctx.storage.get(key);
        if (!stored) return null;
        const updated = { ...stored, ...(readOnly !== undefined ? { readOnly } : {}), ...(newName ? { name: newName } : {}) };
        await this.ctx.storage.put(key, updated);
        return { deviceId: updated.id, name: updated.name, readOnly: Boolean(updated.readOnly), online: dev.online };
      },
      sendControlFrame: async (dev, payload) => {
        const conn = this.findConnection(dev);
        if (!conn) return false;
        try { conn.ws.send(JSON.stringify(payload)); return true; } catch { return false; }
      },
      pingDevice: (dev) => {
        const conn = this.findConnection(dev);
        return conn ? this.wsChannel.ping(conn.ws, dev.id).then((r) => ({ ...r, ...(conn.meta?.sessionId ? { sessionId: conn.meta.sessionId } : {}) })) : Promise.resolve({ ok: false, deviceId: dev.id, error: "Device offline", rttMs: 0 });
      },
      getCachedManifest: async (key, fallbackDeviceId = null) => {
        if (this.toolManifests.has(key)) return this.toolManifests.get(key);
        const devId = fallbackDeviceId || String(key || "").split(":")[0];
        if (devId && this.toolManifests.has(devId)) return this.toolManifests.get(devId);
        const persisted = await this.ctx.storage.get("manifest:" + devId);
        if (Array.isArray(persisted)) { this.toolManifests.set(devId, persisted); return persisted; }
        return null;
      },
      forwardToDevice: (dev, reqSpec) => {
        const conn = this.findConnection(dev);
        return conn ? this.wsChannel.request(conn.ws, reqSpec) : Promise.resolve({ status: 503, headers: { "content-type": "application/json" }, body: '{"error":"Device offline"}' });
      },
      recordAudit: (e) => this.recordAudit(e),
      listAudit: (n) => this.listAudit(n),
      getPlaybooks: async () => (await this.ctx.storage.get("playbooks")) || {},
      savePlaybooks: async (map) => this.ctx.storage.put("playbooks", map),
      buildStatusResource: ({ devices, actor, verified }) => ({
        ok: true, workerVersion: WORKER_VERSION, protocol: HUB_PROTOCOL_VERSION, accessJwtVerified: verified, actor,
        onlineCount: devices.filter((d) => d.online).length, pairedCount: devices.length, selectedDeviceId: devices.find((d) => d.selected)?.id || null
      })
    });
  }

  ensureAuditSchema() {
    if (this.auditInitialized) return;
    this.auditInitialized = true;
    try {
      this.ctx?.storage?.sql?.exec("CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, device_id TEXT NOT NULL, device_name TEXT NOT NULL, mcp_method TEXT NOT NULL, mcp_name TEXT NOT NULL, status INTEGER NOT NULL, duration_ms INTEGER NOT NULL, ok INTEGER NOT NULL, error TEXT NOT NULL)");
    } catch {}
  }

  recordAudit(raw) {
    const e = normalizeAuditEntry(raw, "unknown");
    this.ensureAuditSchema();
    const sql = this.ctx?.storage?.sql;
    if (sql?.exec) {
      try {
        sql.exec("INSERT INTO audit_logs (ts, actor, device_id, device_name, mcp_method, mcp_name, status, duration_ms, ok, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", e.ts, e.actor, e.deviceId, e.deviceName, e.mcpMethod, e.mcpName, e.status, e.durationMs, e.ok ? 1 : 0, e.error);
        sql.exec("DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 500)");
        return;
      } catch {}
    }
    this.auditFallback.unshift(e);
    if (this.auditFallback.length > 200) this.auditFallback.length = 200;
  }

  listAudit(limit = 20) {
    const n = Math.min(50, Math.max(1, Number(limit) || 20));
    this.ensureAuditSchema();
    const sql = this.ctx?.storage?.sql;
    if (sql?.exec) {
      try {
        return [...sql.exec("SELECT ts, actor, device_id, device_name, mcp_method, mcp_name, status, duration_ms, ok, error FROM audit_logs ORDER BY id DESC LIMIT ?", n)].map((r) => ({
          ts: r.ts, actor: r.actor, deviceId: r.device_id, deviceName: r.device_name, mcpMethod: r.mcp_method,
          mcpName: r.mcp_name, status: r.status, durationMs: r.duration_ms, ok: Boolean(r.ok), error: r.error || ""
        }));
      } catch {}
    }
    return this.auditFallback.slice(0, n);
  }

  openSessions() {
    const found = new Map();
    for (const w of this.ctx.getWebSockets()) {
      const a = w.deserializeAttachment();
      if (a?.deviceId && w.readyState === WebSocket.OPEN) {
        const sid = a.sessionId || "default";
        const connKey = a.connKey || `${a.deviceId}:${sid}`;
        found.set(connKey, { ws: w, meta: { ...a, sessionId: sid, connKey } });
      }
    }
    return found;
  }

  open() {
    const found = new Map();
    for (const conn of this.openSessions().values()) {
      found.set(conn.meta.deviceId, conn);
    }
    return found;
  }

  findConnection(dev) {
    if (!dev) return null;
    const sessions = this.openSessions();
    if (dev.connKey && sessions.has(dev.connKey)) return sessions.get(dev.connKey);
    if (dev.sessionId && sessions.has(`${dev.id}:${dev.sessionId}`)) return sessions.get(`${dev.id}:${dev.sessionId}`);
    return this.open().get(dev.id) || null;
  }

  async list() {
    const [r, selected] = await Promise.all([this.ctx.storage.list({ prefix: "device:" }), this.ctx.storage.get("selected")]);
    const sessionsByDevice = new Map();
    for (const conn of this.openSessions().values()) {
      const list = sessionsByDevice.get(conn.meta.deviceId) || [];
      list.push(conn);
      sessionsByDevice.set(conn.meta.deviceId, list);
    }
    return [...r.values()].map((d) => {
      const conns = sessionsByDevice.get(d.id) || [];
      const sessions = conns.map((c) => {
        const ctx = this.deviceContexts.get(c.meta.connKey) || c.meta?.context || null;
        return {
          sessionId: c.meta.sessionId,
          target: `${d.name}#${c.meta.sessionId}`,
          connKey: c.meta.connKey,
          connectedAt: c.meta.connectedAt || "",
          cliVersion: c.meta.cliVersion || d.cliVersion || "",
          clientMode: c.meta.clientMode || d.clientMode || "FULL",
          selected: selected === c.meta.connKey,
          ...(ctx ? { context: ctx } : {}),
          ...(c.meta.e2eePublicKey ? { e2eePublicKey: c.meta.e2eePublicKey } : {})
        };
      });
      const primary = conns.find((c) => c.meta.connKey === selected) || conns[conns.length - 1] || null;
      const context = primary ? this.deviceContexts.get(primary.meta.connKey) || primary.meta?.context || this.deviceContexts.get(d.id) || null : null;
      const e2eePublicKey = primary?.meta?.e2eePublicKey || "";
      const isSelected = selected === d.id || (typeof selected === "string" && selected.startsWith(d.id + ":"));
      return {
        id: d.id, name: d.name, approvedAt: d.approvedAt, lastSeen: primary ? new Date().toISOString() : d.lastSeen || d.approvedAt,
        platform: primary?.meta?.platform || d.platform || "unknown", arch: primary?.meta?.arch || d.arch || "",
        cliVersion: primary?.meta?.cliVersion || d.cliVersion || "", clientMode: primary?.meta?.clientMode || d.clientMode || "FULL",
        readOnly: Boolean(d.readOnly), online: conns.length > 0, selected: isSelected,
        ...(primary ? { sessionId: primary.meta.sessionId, connKey: primary.meta.connKey } : {}),
        sessionCount: sessions.length,
        ...(sessions.length > 0 ? { sessions } : {}),
        ...(context ? { context } : {}),
        ...(e2eePublicKey ? { e2eePublicKey } : {})
      };
    });
  }

  async fetch(req) {
    const p = new URL(req.url).pathname, m = req.method;
    try {
      if (p === "/relay/status" && m === "GET") return json({ ok: true, version: WORKER_VERSION, protocol: HUB_PROTOCOL_VERSION, features: ["heartbeat", "meta-tools", "device-targeting", "multi-session", "multi-lane-multiplexing", "wire-gzip-compression", "ws-binary-frames", "tailscale-p2p-transfer", "tool-profile-minimal", "relay-playbook", "som-gui-click-id", "trigram-live-watcher", "v3-rhai-script", "mem-handle-pool", "ast-outline-read", "event-await", "gui-chain", "apac-location-hint", "rust-native-pty", "fuzzy-edit-diff", "zero-dep-office-docs", "smart-device-fallback", "cancel", "audit", "readonly-lock", "agent-native-discovery", "mcp-2026-07-28", "mcp-2025-11-25", "mcp-file-transfer", "task-webhooks", "sep-2549-cache", "etag-headers", "mcp-tasks-extension", "mcp-resources", "mcp-prompts", "self-healing-errors", "relay-batch", "relay-read-batch", "edge-tool-cache", "hibernation-safe-cache", "ws-streaming-chunks", "e2ee-blind-relay", "native-workspace-index"] });
      if (p === "/relay/pair/start" && m === "POST") return await this.pairStart(req);
      if (p === "/relay/pair/poll" && m === "POST") return await this.pairPoll(req);
      if (p === "/relay/ws" && m === "GET") return await this.connect(req);
      if (p === "/relay/diagnostic" && m === "POST") return await this.diagnostic(req);
      if (p === "/admin/devices" && m === "GET") return await this.dashboard(req);
      if (p.startsWith("/admin/") && m === "POST") return await this.handleAdminPost(p, req);
      if (p === "/mcp" && (m === "POST" || m === "DELETE")) return await this.proxy(req);
      if (p === "/mcp" && m === "GET") return new Response("POST/DELETE only", { status: 405, headers: { allow: "POST, DELETE" } });
      return new Response("Not found", { status: 404 });
    } catch (e) {
      if (e?.statusCode === 413) return new Response("Too large", { status: 413 });
      return json({ error: String(e.message || e).slice(0, 180) }, e?.statusCode || 500);
    }
  }

  approvalBaseUrl(req) {
    if (this.env?.PUBLIC_BASE_URL) return String(this.env.PUBLIC_BASE_URL).replace(/\/+$/, "");
    const u = new URL(req.url);
    return u.hostname.toLowerCase() === "relay.qqking.top" ? "https://mcp.qqking.top" : u.origin;
  }

  async pairStart(req) {
    const d = await readBody(req), name = sanitizeLabel(d.name, "Desktop", 40);
    const machineId = sanitizeShort(d.machineId || "", 40).replace(/[^a-zA-Z0-9._-]/g, "");
    const key = "rate:" + (req.headers.get("cf-connecting-ip") || "unknown");
    let limit = (await this.ctx.storage.get(key)) || { n: 0, until: 0 };
    if (Date.now() > limit.until) limit = { n: 0, until: Date.now() + 300000 };
    if (++limit.n > 5) return json({ error: "Pairing rate limit" }, 429);
    await this.ctx.storage.put(key, limit, { expirationTtl: 360 });
    const pending = await this.ctx.storage.list({ prefix: "pending:" });
    for (const [k, item] of pending) if (item.expires < Date.now()) { await this.ctx.storage.delete(k); pending.delete(k); }
    if (pending.size > 20) return json({ error: "Too many pending devices" }, 429);
    const id = crypto.randomUUID(), proof = hex(32), code = hex(5).toUpperCase();
    await this.ctx.storage.put("pending:" + id, { id, proof, code, name, machineId, expires: Date.now() + 3600000, approved: false }, { expirationTtl: 4200 });
    return json({ pairId: id, proof, code, approvalUrl: `${this.approvalBaseUrl(req)}/admin/devices`, expiresIn: 3600 });
  }

  async pairPoll(req) {
    const { pairId, proof } = await readBody(req);
    const r = await this.ctx.storage.get("pending:" + String(pairId || ""));
    if (!r || !constantTimeEqual(r.proof, String(proof || "")) || r.expires < Date.now()) return json({ error: "Pairing expired" }, 404);
    if (!r.approved) return json({ status: "pending" });
    await this.ctx.storage.delete("pending:" + r.id);
    return json({ status: "approved", deviceId: r.deviceId, token: r.token });
  }

  async authenticateDeviceHeaders(req) {
    const id = req.headers.get("x-device-id") || "", a = req.headers.get("authorization") || "";
    if (!id || !/^Bearer [a-f0-9]{64}$/.test(a)) return null;
    const d = await this.ctx.storage.get("device:" + id);
    return d && constantTimeEqual(d.hash, await sha256Hex(a.slice(7))) ? d : null;
  }

  async connect(req) {
    if (req.headers.get("upgrade")?.toLowerCase() !== "websocket") return new Response("WebSocket required", { status: 426 });
    const device = await this.authenticateDeviceHeaders(req);
    if (!device) return new Response("Unauthorized", { status: 401 });
    const rawSession = sanitizeShort(req.headers.get("x-session-id") || "", 24).replace(/[^a-zA-Z0-9._-]/g, "");
    const sessionId = rawSession || "default";
    const connKey = `${device.id}:${sessionId}`;
    const meta = {
      deviceId: device.id, sessionId, connKey, name: device.name,
      platform: sanitizeShort(req.headers.get("x-device-platform") || device.platform || "unknown", 24),
      arch: sanitizeShort(req.headers.get("x-device-arch") || device.arch || "", 16),
      cliVersion: sanitizeShort(req.headers.get("x-device-version") || device.cliVersion || "", 24),
      clientMode: sanitizeShort(req.headers.get("x-device-mode") || device.clientMode || "FULL", 24),
      connectedAt: new Date().toISOString()
    };
    const nodeVersion = sanitizeShort(req.headers.get("x-device-node") || device.nodeVersion || "", 24);
    const machineId = sanitizeShort(req.headers.get("x-device-machine-id") || device.machineId || "", 40).replace(/[^a-zA-Z0-9._-]/g, "");
    await this.ctx.storage.put("device:" + device.id, { ...device, ...(machineId ? { machineId } : {}), platform: meta.platform, arch: meta.arch, nodeVersion, cliVersion: meta.cliVersion, clientMode: meta.clientMode, lastSeen: meta.connectedAt });
    // Self-heal stale offline duplicates sharing the same device name or machineId
    try {
      const onlineIds = this.open();
      const allDevs = await this.ctx.storage.list({ prefix: "device:" });
      const lowerName = String(device.name || "").toLowerCase();
      for (const [dk, dv] of allDevs) {
        if (!dv || dv.id === device.id || onlineIds.has(dv.id)) continue;
        const sameMachine = Boolean(machineId && dv.machineId && dv.machineId === machineId);
        const sameName = Boolean(lowerName && String(dv.name || "").toLowerCase() === lowerName);
        if (sameMachine || sameName) {
          await Promise.all([this.ctx.storage.delete(dk), this.ctx.storage.delete("manifest:" + dv.id)]);
          this.toolManifests.delete(dv.id);
          this.deviceContexts.delete(dv.id);
        }
      }
    } catch {}
    // Only replace an existing socket for the SAME (deviceId, sessionId); distinct sessions on the same machine coexist!
    for (const w of this.ctx.getWebSockets()) {
      const a = w.deserializeAttachment?.();
      if (a?.deviceId === device.id && (a.sessionId || "default") === sessionId) {
        try { w.close(1000, "Reconnected"); } catch {}
      }
    }
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment(meta);
    // Smart fallback: if the previously selected device is currently offline, auto-promote the newly connected online device
    try {
      const currentSelected = await this.ctx.storage.get("selected");
      const currentSelectedDevId = typeof currentSelected === "string" ? currentSelected.split(":")[0] : "";
      if (currentSelectedDevId && currentSelectedDevId !== device.id && !this.open().has(currentSelectedDevId)) {
        await this.ctx.storage.put("selected", device.id);
      }
    } catch {}
    return new Response(null, { status: 101, webSocket: client });
  }

  async dashboard(req) {
    const [pendingMap, devices] = await Promise.all([this.ctx.storage.list({ prefix: "pending:" }), this.list()]);
    const verified = req.headers.get("x-pcc-verified") === "1", actor = req.headers.get("x-pcc-actor") || "owner";
    const bannerHtml = verified
      ? `<p class="banner ok">Access JWT 签名校验已启用 · 当前身份：${esc(actor)}</p>`
      : '<p class="banner warn">警告：当前处于兼容模式（未配置 CF_ACCESS_TEAM_DOMAIN / CF_ACCESS_AUD 签名校验），请尽快在 Worker 中配置。</p>';
    return html(renderAdminDashboard({ version: WORKER_VERSION, bannerHtml, pending: [...pendingMap.values()], devices, audits: this.listAudit(30), showRevokeAll: true }));
  }

  async handleAdminPost(pathname, req) {
    const redirect = () => Response.redirect(new URL("/admin/devices", req.url).href, 303);
    if (pathname === "/admin/revoke-all") {
      const [devices, manifests] = await Promise.all([this.ctx.storage.list({ prefix: "device:" }), this.ctx.storage.list({ prefix: "manifest:" })]);
      for (const [k] of [...devices, ...manifests]) await this.ctx.storage.delete(k);
      this.toolManifests.clear(); this.deviceContexts.clear();
      await this.ctx.storage.delete("selected");
      for (const w of this.ctx.getWebSockets()) { try { w.close(1008, "All devices revoked"); } catch {} }
      return redirect();
    }
    const body = await readBody(req), id = String(body.id || "");
    if (pathname === "/admin/approve") {
      const key = "pending:" + id, p = await this.ctx.storage.get(key);
      if (!p || p.expires < Date.now() || p.approved) return new Response("Expired", { status: 400 });
      // Idempotent machine-id / orphan dedup: remove stale offline records for the same physical machine
      const onlineIds = new Set([...this.ctx.getWebSockets()].filter((w) => w.readyState === WebSocket.OPEN).map((w) => w.deserializeAttachment?.()?.deviceId).filter(Boolean));
      const existingDevices = await this.ctx.storage.list({ prefix: "device:" });
      for (const [dk, dv] of existingDevices) {
        if (!dv || onlineIds.has(dv.id)) continue;
        const sameMachine = Boolean(p.machineId && dv.machineId && dv.machineId === p.machineId);
        const orphanSameName = dv.name === p.name && (!dv.platform || dv.platform === "unknown");
        if (sameMachine || orphanSameName) {
          await Promise.all([this.ctx.storage.delete(dk), this.ctx.storage.delete("manifest:" + dv.id)]);
          this.toolManifests.delete(dv.id);
          this.deviceContexts.delete(dv.id);
        }
      }
      const deviceId = crypto.randomUUID(), token = hex(32);
      await this.ctx.storage.put("device:" + deviceId, { id: deviceId, name: p.name, ...(p.machineId ? { machineId: p.machineId } : {}), hash: await sha256Hex(token), approvedAt: new Date().toISOString(), readOnly: false });
      await this.ctx.storage.put(key, { ...p, approved: true, deviceId, token, expires: Date.now() + 600000 }, { expirationTtl: 600 });
      return redirect();
    }
    if (pathname === "/admin/revoke") {
      await Promise.all([this.ctx.storage.delete("device:" + id), this.ctx.storage.delete("manifest:" + id)]);
      this.toolManifests.delete(id); this.deviceContexts.delete(id);
      if ((await this.ctx.storage.get("selected")) === id) await this.ctx.storage.delete("selected");
      for (const w of this.ctx.getWebSockets()) if (w.deserializeAttachment()?.deviceId === id) { try { w.close(1008, "Revoked"); } catch {} }
      return redirect();
    }
    const devKey = "device:" + id, existing = await this.ctx.storage.get(devKey);
    if (!existing) return new Response("Unknown", { status: 404 });
    if (pathname === "/admin/select") await this.ctx.storage.put("selected", id);
    else if (pathname === "/admin/rename") await this.ctx.storage.put(devKey, { ...existing, name: sanitizeLabel(body.name, existing.name, 40) });
    else if (pathname === "/admin/readonly") await this.ctx.storage.put(devKey, { ...existing, readOnly: !existing.readOnly });
    else return new Response("Not found", { status: 404 });
    return redirect();
  }

  async diagnostic(req) {
    const device = await this.authenticateDeviceHeaders(req);
    if (!device) return json({ error: "Unauthorized" }, 401);
    const body = await readLimitedText(req, 8192);
    let msg;
    try { msg = JSON.parse(body); } catch { return json({ error: "Invalid JSON" }, 400); }
    if (msg.jsonrpc !== "2.0" || !["initialize", "notifications/initialized", "tools/list", "server/discover", "ping"].includes(msg.method)) return json({ error: "Diagnostic method denied" }, 403);
    const h = new Headers({ "content-type": "application/json", accept: "application/json, text/event-stream", "x-pcc-actor": "device-diagnostic:" + device.id.slice(0, 8) });
    for (const k of ["mcp-session-id", "mcp-protocol-version"]) if (req.headers.has(k)) h.set(k, req.headers.get(k));
    return this.proxy(new Request(`${this.approvalBaseUrl(req)}/mcp`, { method: "POST", headers: h, body }), device.id);
  }

  async buildEdgeInitializeResponse(rpc) {
    return json(this.core.buildInitializePayload(rpc, await this.list()));
  }

  async proxy(req, forcedId = null) {
    const body = req.method === "DELETE" ? "" : await readLimitedText(req, MAX_MCP_BYTES);
    const headers = Object.fromEntries([...req.headers.entries()].map(([k, v]) => [k.toLowerCase(), v]));
    const urlProfile = new URL(req.url).searchParams.get("profile");
    if (urlProfile && !headers["x-pcc-tool-profile"]) headers["x-pcc-tool-profile"] = urlProfile.toLowerCase();
    const out = await this.core.handleMcp({
      method: req.method, headers, body, actor: req.headers.get("x-pcc-actor") || "owner",
      verified: req.headers.get("x-pcc-verified") === "1", forcedId, signal: req.signal || null
    });
    if (out.bodyStream) return new Response(out.bodyStream, { status: out.status, headers: out.headers });
    return new Response([202, 204].includes(out.status) ? null : out.body, { status: out.status, headers: out.headers });
  }

  async webSocketMessage(ws, message) {
    await this.wsChannel.handleMessage(ws, message, ws.deserializeAttachment?.()?.deviceId || "");
  }

  async webSocketClose(ws) {
    const meta = ws.deserializeAttachment?.();
    if (meta?.deviceId) {
      if (meta.connKey) {
        this.toolManifests.delete(meta.connKey);
        this.deviceContexts.delete(meta.connKey);
      }
      const stillOpen = [...this.ctx.getWebSockets()].some((w) => w !== ws && w.readyState === WebSocket.OPEN && w.deserializeAttachment()?.deviceId === meta.deviceId);
      if (!stillOpen) {
        this.toolManifests.delete(meta.deviceId); this.deviceContexts.delete(meta.deviceId);
        try { await this.ctx.storage.delete("manifest:" + meta.deviceId); } catch {}
      }
      try {
        const stored = await this.ctx.storage.get("device:" + meta.deviceId);
        if (stored) await this.ctx.storage.put("device:" + meta.deviceId, { ...stored, lastSeen: new Date().toISOString() });
      } catch {}
    }
    this.wsChannel.handleDisconnect(ws);
  }

  async webSocketError(ws) { return this.webSocketClose(ws); }
}
