import fs from "node:fs";
import { execFile, spawn, spawnSync } from "node:child_process";
import { constantTimeEqual } from "../core/mcp-hub.mjs";
import { isTailscaleIp, normalizeIpHost } from "./proxy.mjs";

export const DEFAULT_TAILSCALE_HTTPS_PORT = 8443;
export const DEFAULT_TAILSCALE_DIRECT_PORT = 8718;

export const stripTrailingDot = (name) => String(name || "").trim().replace(/\.+$/, "");

export function isLoopbackIp(rawIp) {
  const ip = normalizeIpHost(rawIp);
  return ip === "127.0.0.1" || ip === "::1" || ip === "localhost";
}

export function extractForwardedPeerIp(headerValue) {
  const parts = String(headerValue || "").split(",").map((s) => normalizeIpHost(s)).filter(Boolean);
  // Rightmost entry appended by trusted local tailscaled reverse proxy (anti-spoofing)
  return parts.length ? parts[parts.length - 1] : "";
}

function execFileAsync(bin, args, opts) {
  return new Promise((resolve) => {
    execFile(bin, args, opts, (error, stdout, stderr) => {
      resolve({
        error: error || null,
        status: error ? (typeof error.code === "number" ? error.code : 1) : 0,
        stdout: String(stdout || ""),
        stderr: String(stderr || "")
      });
    });
  });
}

export function findTailscaleBinary({
  platform = process.platform,
  env = process.env,
  existsSync = fs.existsSync,
  spawnSyncFn = spawnSync
} = {}) {
  const explicit = String(env?.TAILSCALE_BIN || "").trim();
  if (explicit) return explicit;
  const candidates =
    platform === "win32"
      ? ["tailscale.exe", "C:\\Program Files\\Tailscale\\tailscale.exe", "C:\\Program Files (x86)\\Tailscale\\tailscale.exe"]
      : platform === "darwin"
        ? ["tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale", "/opt/homebrew/bin/tailscale", "/usr/local/bin/tailscale"]
        : ["tailscale", "/usr/bin/tailscale", "/usr/local/bin/tailscale"];
  for (const c of candidates) {
    if (c.includes("/") || c.includes("\\")) {
      if (existsSync(c)) return c;
      continue;
    }
    const probe = spawnSyncFn(c, ["version"], { encoding: "utf8", timeout: 2500, windowsHide: true });
    if (!probe.error || probe.error.code !== "ENOENT") return c;
  }
  return null;
}

const pickIpv4 = (ips = []) => ips.find((ip) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(String(ip))) || "";
const pickIpv6 = (ips = []) => ips.find((ip) => String(ip).includes(":")) || "";

function normalizeUserMap(rawUsers) {
  const map = new Map();
  if (!rawUsers || typeof rawUsers !== "object") return map;
  for (const [key, u] of Object.entries(rawUsers)) {
    if (!u || typeof u !== "object") continue;
    const id = String(u.ID ?? key);
    map.set(id, { id, loginName: String(u.LoginName || "").trim().toLowerCase(), displayName: String(u.DisplayName || "").trim() });
  }
  return map;
}

function normalizeNode(raw, users, selfUserId = "") {
  if (!raw || typeof raw !== "object") return null;
  const ips = Array.isArray(raw.TailscaleIPs) ? raw.TailscaleIPs.map((s) => String(s).trim()).filter(Boolean) : [];
  const tags = Array.isArray(raw.Tags) ? raw.Tags.map((s) => String(s).trim().toLowerCase()).filter(Boolean) : [];
  const userId = raw.UserID !== undefined && raw.UserID !== null ? String(raw.UserID) : "";
  const user = users.get(userId) || null;
  const loginName = user?.loginName || "";
  const isTagged = tags.length > 0 || loginName === "tagged-devices";
  const dnsName = stripTrailingDot(raw.DNSName || "");
  const hostName = String(raw.HostName || (dnsName ? dnsName.split(".")[0] : "") || "").trim();
  return {
    id: String(raw.ID || raw.PublicKey || dnsName || hostName || ""),
    hostName, dnsName, ips, ipv4: pickIpv4(ips), ipv6: pickIpv6(ips),
    os: String(raw.OS || "unknown").toLowerCase(),
    online: raw.Online !== undefined ? Boolean(raw.Online) : true,
    active: Boolean(raw.Active),
    userId, loginName, displayName: user?.displayName || "",
    tags, isTagged, lastSeen: raw.LastSeen || null,
    relay: String(raw.Relay || ""), curAddr: String(raw.CurAddr || ""),
    isSameUser: Boolean(selfUserId && userId && userId === selfUserId && !isTagged)
  };
}

export function parseTailscaleStatus(raw) {
  if (!raw || typeof raw !== "object") {
    return { running: false, backendState: "Unknown", magicDnsSuffix: "", certDomains: [], httpsEnabled: false, self: null, peers: [] };
  }
  const backendState = String(raw.BackendState || "Unknown");
  const running = backendState === "Running";
  const users = normalizeUserMap(raw.User);
  const selfUserId = raw.Self?.UserID !== undefined && raw.Self?.UserID !== null ? String(raw.Self.UserID) : "";
  const self = normalizeNode(raw.Self, users, selfUserId);
  if (self) self.online = running;
  const certDomains = Array.isArray(raw.CertDomains) ? raw.CertDomains.map((d) => stripTrailingDot(d)).filter(Boolean) : [];
  const magicDnsSuffix = stripTrailingDot(raw.MagicDNSSuffix || raw.CurrentTailnet?.MagicDNSSuffix || "");
  const peers = Object.values(raw.Peer && typeof raw.Peer === "object" ? raw.Peer : {})
    .map((p) => normalizeNode(p, users, selfUserId))
    .filter(Boolean)
    .sort((a, b) => Number(b.online) - Number(a.online) || a.hostName.localeCompare(b.hostName));
  return { running, backendState, magicDnsSuffix, certDomains, httpsEnabled: certDomains.length > 0, self, peers };
}

function statusFromExecResult(resolvedBin, res) {
  const empty = { installed: true, bin: resolvedBin, running: false, magicDnsSuffix: "", certDomains: [], httpsEnabled: false, self: null, peers: [] };
  if (res.error) return { ...empty, backendState: "Error", error: res.error.message || "Failed to execute tailscale status" };
  if (res.status !== 0) return { ...empty, backendState: "Stopped", error: String(res.stderr || res.stdout || "").trim().slice(0, 180) || `tailscale status exited with code ${res.status}` };
  try {
    return { installed: true, bin: resolvedBin, ...parseTailscaleStatus(JSON.parse(res.stdout || "{}")) };
  } catch (e) {
    return { ...empty, backendState: "ParseError", error: "Invalid JSON from tailscale status: " + (e?.message || e) };
  }
}

const NOT_INSTALLED_STATUS = {
  installed: false, running: false, backendState: "NotInstalled",
  magicDnsSuffix: "", certDomains: [], httpsEnabled: false, self: null, peers: [], error: "Tailscale CLI not found"
};

export function getTailscaleStatus({ bin = null, platform = process.platform, env = process.env, existsSync = fs.existsSync, spawnSyncFn = spawnSync } = {}) {
  const resolvedBin = bin || findTailscaleBinary({ platform, env, existsSync, spawnSyncFn });
  if (!resolvedBin) return { ...NOT_INSTALLED_STATUS };
  return statusFromExecResult(resolvedBin, spawnSyncFn(resolvedBin, ["status", "--json"], { encoding: "utf8", timeout: 5000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }));
}

export async function getTailscaleStatusAsync({ bin = null, platform = process.platform, env = process.env, existsSync = fs.existsSync, spawnSyncFn = spawnSync } = {}) {
  const resolvedBin = bin || findTailscaleBinary({ platform, env, existsSync, spawnSyncFn });
  if (!resolvedBin) return { ...NOT_INSTALLED_STATUS };
  const res = await execFileAsync(resolvedBin, ["status", "--json"], { encoding: "utf8", timeout: 5000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 });
  return statusFromExecResult(resolvedBin, res);
}

export function parseWhoIsOutput(raw) {
  if (!raw || typeof raw !== "object") return { ok: false, error: "Empty whois payload" };
  const node = raw.Node || {};
  const profile = raw.UserProfile || {};
  const loginName = String(profile.LoginName || "").trim().toLowerCase();
  const tags = Array.isArray(node.Tags) ? node.Tags.map((t) => String(t).trim().toLowerCase()).filter(Boolean) : [];
  const ips = Array.isArray(node.Addresses) ? node.Addresses.map((c) => normalizeIpHost(String(c).split("/")[0])).filter(Boolean) : [];
  const dnsName = stripTrailingDot(node.Name || "");
  return {
    ok: true,
    userId: profile.ID !== undefined && profile.ID !== null ? String(profile.ID) : String(node.User || ""),
    loginName,
    displayName: String(profile.DisplayName || "").trim(),
    nodeId: String(node.StableID || node.ID || "").trim(),
    nodeName: String(node.ComputedName || node.Hostinfo?.Hostname || (dnsName ? dnsName.split(".")[0] : "")).trim(),
    dnsName, tags, ips,
    isTagged: tags.length > 0 || loginName === "tagged-devices"
  };
}

export function createWhoIsResolver({ bin = "tailscale", spawnSyncFn = null, ttlMs = 15000, maxEntries = 256, now = () => Date.now() } = {}) {
  const cache = new Map();
  const inflight = new Map();

  return async function resolveWhoIs(rawIp) {
    const ip = normalizeIpHost(rawIp);
    if (!isTailscaleIp(ip)) return { ok: false, error: "Not a Tailscale IP address" };
    const ts = now();
    const cached = cache.get(ip);
    if (cached && cached.expiresAt > ts) return cached.value;
    if (inflight.has(ip)) return inflight.get(ip);

    const task = (async () => {
      const opts = { encoding: "utf8", timeout: 4000, windowsHide: true, maxBuffer: 512 * 1024 };
      // Use non-blocking async execFile in production; allow injected spawnSyncFn for deterministic unit tests
      const res = typeof spawnSyncFn === "function"
        ? spawnSyncFn(bin, ["whois", "--json", ip], opts)
        : await execFileAsync(bin, ["whois", "--json", ip], opts);
      if (res.error || res.status !== 0) {
        return { ok: false, error: String(res.stderr || res.error?.message || `tailscale whois exited with ${res.status}`).trim().slice(0, 160) };
      }
      let parsed;
      try { parsed = parseWhoIsOutput(JSON.parse(res.stdout || "{}")); } catch { return { ok: false, error: "Invalid JSON from tailscale whois" }; }
      if (!parsed.ok) return parsed;
      if (cache.size >= maxEntries) {
        const oldestKey = cache.keys().next().value;
        if (oldestKey !== undefined) cache.delete(oldestKey);
      }
      cache.set(ip, { value: parsed, expiresAt: ts + ttlMs });
      return parsed;
    })();

    inflight.set(ip, task);
    try { return await task; } finally { inflight.delete(ip); }
  };
}

export function buildTailscaleNodeUrls(tsStatus, { httpsPort = DEFAULT_TAILSCALE_HTTPS_PORT, directPort = DEFAULT_TAILSCALE_DIRECT_PORT } = {}) {
  const dnsName = stripTrailingDot(tsStatus?.self?.dnsName || "");
  const ipv4 = String(tsStatus?.self?.ipv4 || "").trim();
  const httpsEnabled = Boolean(tsStatus?.httpsEnabled && dnsName);
  const httpsBase = httpsEnabled ? `https://${dnsName}${Number(httpsPort) === 443 ? "" : `:${httpsPort}`}` : "";
  const directBase = ipv4 ? `http://${ipv4}:${directPort}` : "";
  return {
    dnsName, ipv4, httpsEnabled, httpsBase,
    httpsMcpUrl: httpsBase ? `${httpsBase}/mcp` : "",
    directBase,
    directMcpUrl: directBase ? `${directBase}/mcp` : "",
    preferredBase: httpsBase || directBase,
    preferredMcpUrl: httpsBase ? `${httpsBase}/mcp` : directBase ? `${directBase}/mcp` : ""
  };
}

export function buildAllowedTailscaleHosts({ mode, bindHost = "", actualPort, httpsPort = DEFAULT_TAILSCALE_HTTPS_PORT, self = null }) {
  const hosts = new Set();
  const dns = stripTrailingDot(self?.dnsName || "").toLowerCase();
  const shortHost = String(self?.hostName || "").trim().toLowerCase();
  const ipv4 = String(self?.ipv4 || "").trim();
  const ipv6 = String(self?.ipv6 || "").trim();
  if (mode === "serve") {
    for (const h of [`127.0.0.1:${actualPort}`, `localhost:${actualPort}`, `[::1]:${actualPort}`]) hosts.add(h);
    for (const h of [dns, shortHost, ipv4].filter(Boolean)) { hosts.add(h); hosts.add(`${h}:${httpsPort}`); }
  } else {
    for (const h of [bindHost, ipv4, dns, shortHost].filter(Boolean)) hosts.add(`${h}:${actualPort}`);
    if (ipv6) hosts.add(`[${ipv6}]:${actualPort}`);
  }
  return [...hosts];
}

export function normalizeAllowedPrincipals({ selfStatus = null, allowedUsers = [], allowedTags = [] } = {}) {
  const users = new Set((allowedUsers || []).map((u) => String(u || "").trim().toLowerCase()).filter((u) => u && u !== "tagged-devices"));
  const tags = new Set(
    (allowedTags || []).map((t) => { const s = String(t || "").trim().toLowerCase(); return s ? (s.startsWith("tag:") ? s : `tag:${s}`) : ""; }).filter(Boolean)
  );
  if (users.size === 0 && tags.size === 0) {
    const selfLogin = String(selfStatus?.self?.loginName || "").trim().toLowerCase();
    if (selfLogin && !selfStatus?.self?.isTagged && selfLogin !== "tagged-devices") users.add(selfLogin);
  }
  return { users, tags };
}

export async function authorizeTailscaleRequest({
  mode = "serve", headers = {}, remoteAddress = "", selfStatus = null,
  allowedUsers = [], allowedTags = [], sharedToken = "", allowedHosts = [],
  allowSameOrigin = false, whoisFn = null
} = {}) {
  const getHeader = (name) => {
    const lower = name.toLowerCase();
    if (typeof headers.get === "function") return headers.get(lower) || "";
    for (const [k, v] of Object.entries(headers || {})) {
      if (k.toLowerCase() === lower) return Array.isArray(v) ? v.join(", ") : String(v ?? "");
    }
    return "";
  };

  const hostHeader = getHeader("host");
  if (allowedHosts?.length > 0 && !allowedHosts.some((h) => String(h || "").trim().toLowerCase() === hostHeader.trim().toLowerCase())) {
    return { ok: false, status: 403, error: "Forbidden: invalid Host header" };
  }

  const originHeader = getHeader("origin");
  if (originHeader) {
    if (!allowSameOrigin) return { ok: false, status: 403, error: "Forbidden: browser Origin header not allowed" };
    let originHost = "";
    try { originHost = new URL(originHeader).host.toLowerCase(); } catch {}
    if (!originHost || originHost !== hostHeader.trim().toLowerCase()) {
      return { ok: false, status: 403, error: "Forbidden: cross-origin request rejected" };
    }
  }

  const tokenConfigured = Boolean(String(sharedToken || "").trim());
  if (tokenConfigured) {
    const auth = getHeader("authorization");
    if (!auth.startsWith("Bearer ") || !constantTimeEqual(auth.slice(7), sharedToken)) {
      return { ok: false, status: 401, error: "Unauthorized: invalid Tailscale node bearer token" };
    }
  }

  const { users, tags } = normalizeAllowedPrincipals({ selfStatus, allowedUsers, allowedTags });
  if (users.size === 0 && tags.size === 0 && !tokenConfigured) {
    return { ok: false, status: 503, error: "Tailscale authorization not configured (self node is tagged or has no user login; pass --allow-ts-user, --allow-ts-tag, or --token)" };
  }

  const checkPrincipal = (loginName, peerTags = [], isTagged = false) => {
    const login = String(loginName || "").trim().toLowerCase();
    if (!isTagged && login && login !== "tagged-devices" && users.has(login)) return { allowed: true, actor: login };
    for (const t of peerTags || []) {
      const tag = String(t || "").trim().toLowerCase();
      if (tags.has(tag)) return { allowed: true, actor: tag };
    }
    if (users.size === 0 && tags.size === 0 && tokenConfigured) return { allowed: true, actor: login || peerTags?.[0] || "token-peer" };
    return { allowed: false };
  };

  if (mode === "direct") {
    const peerIp = normalizeIpHost(remoteAddress);
    if (!isTailscaleIp(peerIp)) return { ok: false, status: 403, error: "Forbidden: source IP is outside Tailscale CGNAT/ULA range" };
    if (typeof whoisFn !== "function") return { ok: false, status: 503, error: "Tailscale WhoIs verifier unavailable" };
    const whois = await whoisFn(peerIp);
    if (!whois?.ok) return { ok: false, status: 403, error: `Tailscale WhoIs verification failed: ${whois?.error || "unknown"}` };
    const verdict = checkPrincipal(whois.loginName, whois.tags, whois.isTagged);
    if (!verdict.allowed) return { ok: false, status: 403, error: `Forbidden: Tailscale peer (${whois.loginName || whois.tags.join(",") || peerIp}) is not in the allowlist` };
    return { ok: true, verified: true, transport: "tailscale-direct", actor: verdict.actor, peer: { ...whois, ip: peerIp } };
  }

  if (mode === "serve") {
    if (!isLoopbackIp(remoteAddress)) return { ok: false, status: 403, error: "Forbidden: Tailscale Serve backend accepts loopback proxy traffic only" };
    const headerLogin = getHeader("tailscale-user-login").trim().toLowerCase();
    const forwardedIp = extractForwardedPeerIp(getHeader("x-forwarded-for"));
    if (forwardedIp) {
      if (!isTailscaleIp(forwardedIp)) return { ok: false, status: 403, error: "Forbidden: X-Forwarded-For is not a Tailscale IP" };
      if (typeof whoisFn === "function") {
        const whois = await whoisFn(forwardedIp);
        if (!whois?.ok) return { ok: false, status: 403, error: `Tailscale WhoIs check failed: ${whois?.error || "unknown"}` };
        if (headerLogin && !whois.isTagged && whois.loginName && headerLogin !== whois.loginName) {
          return { ok: false, status: 403, error: "Forbidden: Tailscale-User-Login mismatch with peer WhoIs" };
        }
        const verdict = checkPrincipal(whois.loginName || headerLogin, whois.tags, whois.isTagged);
        if (!verdict.allowed) return { ok: false, status: 403, error: `Forbidden: Tailscale peer (${whois.loginName || whois.tags.join(",") || forwardedIp}) is not authorized` };
        return { ok: true, verified: true, transport: "tailscale-serve", actor: verdict.actor, peer: { ...whois, ip: forwardedIp } };
      }
    }
    if (!headerLogin) return { ok: false, status: 403, error: "Forbidden: missing Tailscale-User-Login header" };
    const verdict = checkPrincipal(headerLogin, [], headerLogin === "tagged-devices");
    if (!verdict.allowed) return { ok: false, status: 403, error: `Forbidden: Tailscale user "${headerLogin}" is not authorized` };
    return { ok: true, verified: true, transport: "tailscale-serve", actor: verdict.actor, peer: { loginName: headerLogin, ip: forwardedIp || "" } };
  }

  return { ok: false, status: 403, error: `Unsupported Tailscale auth mode "${mode}"` };
}

export function spawnTailscaleServe({
  bin = "tailscale", localPort, httpsPort = DEFAULT_TAILSCALE_HTTPS_PORT, mountPath = "",
  spawnFn = spawn, onLog = () => {}, onExit = () => {}
} = {}) {
  const args = ["serve", `--https=${httpsPort}`, ...(mountPath ? [`--set-path=${mountPath}`] : []), `http://127.0.0.1:${localPort}`];
  const child = spawnFn(bin, args, { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
  child.stdout?.on("data", (c) => { const s = String(c).trim(); if (s) onLog("info", "[tailscale serve] " + s.slice(0, 240)); });
  child.stderr?.on("data", (c) => { const s = String(c).trim(); if (s) onLog("warn", "[tailscale serve] " + s.slice(0, 240)); });
  child.on("exit", (code, signal) => onExit(code, signal));
  return {
    child,
    args,
    stop: () => { try { if (child.exitCode === null && !child.killed) child.kill("SIGTERM"); } catch {} }
  };
}

export async function startServeWithCheck({ bin, localPort, httpsPort, spawnServeFn = spawnTailscaleServe, onLog = () => {}, onServerClose = async () => {} }) {
  let earlyExit = null;
  const handle = spawnServeFn({
    bin, localPort, httpsPort, onLog,
    onExit: (code, signal) => {
      earlyExit = { code, signal };
      if (code !== 0 && code !== null) onLog("warn", `⚠️ tailscale serve exited (code=${code}, signal=${signal || "none"})`);
    }
  });
  await new Promise((r) => setTimeout(r, 350));
  if (earlyExit && earlyExit.code !== 0) {
    await onServerClose();
    throw new Error(`tailscale serve failed to start (exit ${earlyExit.code}). Enable Tailscale Serve & HTTPS or pass --ts-direct.`);
  }
  return handle;
}
