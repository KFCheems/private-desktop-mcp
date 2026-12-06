import fs from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { constantTimeEqual } from "../core/mcp-hub.mjs";
import { isTailscaleIp, normalizeIpHost } from "./proxy.mjs";

export const DEFAULT_TAILSCALE_HTTPS_PORT = 8443;
export const DEFAULT_TAILSCALE_DIRECT_PORT = 8718;

export function stripTrailingDot(name) {
  return String(name || "").trim().replace(/\.+$/, "");
}

export function isLoopbackIp(rawIp) {
  const ip = normalizeIpHost(rawIp);
  return ip === "127.0.0.1" || ip === "::1" || ip === "localhost";
}

export function extractForwardedPeerIp(headerValue) {
  const parts = String(headerValue || "")
    .split(",")
    .map((s) => normalizeIpHost(s))
    .filter(Boolean);
  if (!parts.length) return "";
  // Use the last entry appended by the trusted local tailscaled reverse proxy,
  // preventing clients from spoofing leading X-Forwarded-For values.
  return parts[parts.length - 1];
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
      ? [
          "tailscale.exe",
          "C:\\Program Files\\Tailscale\\tailscale.exe",
          "C:\\Program Files (x86)\\Tailscale\\tailscale.exe"
        ]
      : platform === "darwin"
        ? [
            "tailscale",
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
            "/opt/homebrew/bin/tailscale",
            "/usr/local/bin/tailscale"
          ]
        : ["tailscale", "/usr/bin/tailscale", "/usr/local/bin/tailscale"];

  for (const candidate of candidates) {
    if (candidate.includes("/") || candidate.includes("\\")) {
      if (existsSync(candidate)) return candidate;
      continue;
    }
    const probe = spawnSyncFn(candidate, ["version"], {
      encoding: "utf8",
      timeout: 2500,
      windowsHide: true
    });
    if (!probe.error || probe.error.code !== "ENOENT") {
      return candidate;
    }
  }
  return null;
}

function pickIpv4(ips = []) {
  return ips.find((ip) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(String(ip))) || "";
}

function pickIpv6(ips = []) {
  return ips.find((ip) => String(ip).includes(":")) || "";
}

function normalizeUserMap(rawUsers) {
  const map = new Map();
  if (!rawUsers || typeof rawUsers !== "object") return map;
  for (const [key, u] of Object.entries(rawUsers)) {
    if (!u || typeof u !== "object") continue;
    const id = String(u.ID ?? key);
    map.set(id, {
      id,
      loginName: String(u.LoginName || "").trim().toLowerCase(),
      displayName: String(u.DisplayName || "").trim()
    });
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
  const id = String(raw.ID || raw.PublicKey || dnsName || hostName || "");
  return {
    id,
    hostName,
    dnsName,
    ips,
    ipv4: pickIpv4(ips),
    ipv6: pickIpv6(ips),
    os: String(raw.OS || "unknown").toLowerCase(),
    online: raw.Online !== undefined ? Boolean(raw.Online) : true,
    active: Boolean(raw.Active),
    userId,
    loginName,
    displayName: user?.displayName || "",
    tags,
    isTagged,
    lastSeen: raw.LastSeen || null,
    relay: String(raw.Relay || ""),
    curAddr: String(raw.CurAddr || ""),
    isSameUser: Boolean(selfUserId && userId && userId === selfUserId && !isTagged)
  };
}

export function parseTailscaleStatus(raw) {
  if (!raw || typeof raw !== "object") {
    return {
      running: false,
      backendState: "Unknown",
      magicDnsSuffix: "",
      certDomains: [],
      httpsEnabled: false,
      self: null,
      peers: []
    };
  }
  const backendState = String(raw.BackendState || "Unknown");
  const running = backendState === "Running";
  const users = normalizeUserMap(raw.User);
  const selfRaw = raw.Self || null;
  const selfUserId = selfRaw?.UserID !== undefined && selfRaw?.UserID !== null ? String(selfRaw.UserID) : "";
  const self = normalizeNode(selfRaw, users, selfUserId);
  if (self) self.online = running;

  const certDomains = Array.isArray(raw.CertDomains)
    ? raw.CertDomains.map((d) => stripTrailingDot(d)).filter(Boolean)
    : [];
  const magicDnsSuffix = stripTrailingDot(raw.MagicDNSSuffix || raw.CurrentTailnet?.MagicDNSSuffix || "");
  const peerMap = raw.Peer && typeof raw.Peer === "object" ? raw.Peer : {};
  const peers = [];
  for (const rawPeer of Object.values(peerMap)) {
    const peer = normalizeNode(rawPeer, users, selfUserId);
    if (peer) peers.push(peer);
  }
  peers.sort((a, b) => Number(b.online) - Number(a.online) || a.hostName.localeCompare(b.hostName));

  return {
    running,
    backendState,
    magicDnsSuffix,
    certDomains,
    httpsEnabled: certDomains.length > 0,
    self,
    peers
  };
}

export function getTailscaleStatus({
  bin = null,
  platform = process.platform,
  env = process.env,
  existsSync = fs.existsSync,
  spawnSyncFn = spawnSync
} = {}) {
  const resolvedBin = bin || findTailscaleBinary({ platform, env, existsSync, spawnSyncFn });
  if (!resolvedBin) {
    return {
      installed: false,
      running: false,
      backendState: "NotInstalled",
      magicDnsSuffix: "",
      certDomains: [],
      httpsEnabled: false,
      self: null,
      peers: [],
      error: "Tailscale CLI not found"
    };
  }

  const res = spawnSyncFn(resolvedBin, ["status", "--json"], {
    encoding: "utf8",
    timeout: 5000,
    windowsHide: true,
    maxBuffer: 4 * 1024 * 1024
  });
  if (res.error) {
    return {
      installed: true,
      bin: resolvedBin,
      running: false,
      backendState: "Error",
      magicDnsSuffix: "",
      certDomains: [],
      httpsEnabled: false,
      self: null,
      peers: [],
      error: res.error.message || "Failed to execute tailscale status"
    };
  }
  if (res.status !== 0) {
    const errText = String(res.stderr || res.stdout || "").trim().slice(0, 180);
    return {
      installed: true,
      bin: resolvedBin,
      running: false,
      backendState: "Stopped",
      magicDnsSuffix: "",
      certDomains: [],
      httpsEnabled: false,
      self: null,
      peers: [],
      error: errText || `tailscale status exited with code ${res.status}`
    };
  }

  try {
    const parsed = parseTailscaleStatus(JSON.parse(res.stdout || "{}"));
    return {
      installed: true,
      bin: resolvedBin,
      ...parsed
    };
  } catch (e) {
    return {
      installed: true,
      bin: resolvedBin,
      running: false,
      backendState: "ParseError",
      magicDnsSuffix: "",
      certDomains: [],
      httpsEnabled: false,
      self: null,
      peers: [],
      error: "Invalid JSON from tailscale status: " + (e?.message || e)
    };
  }
}

export function parseWhoIsOutput(raw) {
  if (!raw || typeof raw !== "object") return { ok: false, error: "Empty whois payload" };
  const node = raw.Node || {};
  const profile = raw.UserProfile || {};
  const loginName = String(profile.LoginName || "").trim().toLowerCase();
  const displayName = String(profile.DisplayName || "").trim();
  const tags = Array.isArray(node.Tags) ? node.Tags.map((t) => String(t).trim().toLowerCase()).filter(Boolean) : [];
  const ips = Array.isArray(node.Addresses)
    ? node.Addresses.map((cidr) => normalizeIpHost(String(cidr).split("/")[0])).filter(Boolean)
    : [];
  const dnsName = stripTrailingDot(node.Name || "");
  const nodeName = String(node.ComputedName || node.Hostinfo?.Hostname || (dnsName ? dnsName.split(".")[0] : "")).trim();
  const nodeId = String(node.StableID || node.ID || "").trim();
  const userId = profile.ID !== undefined && profile.ID !== null ? String(profile.ID) : String(node.User || "");
  const isTagged = tags.length > 0 || loginName === "tagged-devices";
  return {
    ok: true,
    userId,
    loginName,
    displayName,
    nodeId,
    nodeName,
    dnsName,
    tags,
    ips,
    isTagged
  };
}

export function createWhoIsResolver({
  bin = "tailscale",
  spawnSyncFn = spawnSync,
  ttlMs = 15000,
  maxEntries = 256,
  now = () => Date.now()
} = {}) {
  const cache = new Map();

  return async function resolveWhoIs(rawIp) {
    const ip = normalizeIpHost(rawIp);
    if (!isTailscaleIp(ip)) {
      return { ok: false, error: "Not a Tailscale IP address" };
    }
    const ts = now();
    const cached = cache.get(ip);
    if (cached && cached.expiresAt > ts) {
      return cached.value;
    }

    const res = spawnSyncFn(bin, ["whois", "--json", ip], {
      encoding: "utf8",
      timeout: 4000,
      windowsHide: true,
      maxBuffer: 512 * 1024
    });
    if (res.error || res.status !== 0) {
      return {
        ok: false,
        error: String(res.stderr || res.error?.message || `tailscale whois exited with ${res.status}`).trim().slice(0, 160)
      };
    }

    let parsed;
    try {
      parsed = parseWhoIsOutput(JSON.parse(res.stdout || "{}"));
    } catch {
      return { ok: false, error: "Invalid JSON from tailscale whois" };
    }
    if (!parsed.ok) return parsed;

    if (cache.size >= maxEntries) {
      const oldestKey = cache.keys().next().value;
      if (oldestKey !== undefined) cache.delete(oldestKey);
    }
    cache.set(ip, { value: parsed, expiresAt: ts + ttlMs });
    return parsed;
  };
}

export function buildTailscaleNodeUrls(
  tsStatus,
  { httpsPort = DEFAULT_TAILSCALE_HTTPS_PORT, directPort = DEFAULT_TAILSCALE_DIRECT_PORT } = {}
) {
  const dnsName = stripTrailingDot(tsStatus?.self?.dnsName || "");
  const ipv4 = String(tsStatus?.self?.ipv4 || "").trim();
  const httpsEnabled = Boolean(tsStatus?.httpsEnabled && dnsName);
  const httpsBase = httpsEnabled ? `https://${dnsName}${Number(httpsPort) === 443 ? "" : `:${httpsPort}`}` : "";
  const directBase = ipv4 ? `http://${ipv4}:${directPort}` : "";
  return {
    dnsName,
    ipv4,
    httpsEnabled,
    httpsBase,
    httpsMcpUrl: httpsBase ? `${httpsBase}/mcp` : "",
    directBase,
    directMcpUrl: directBase ? `${directBase}/mcp` : "",
    preferredBase: httpsBase || directBase,
    preferredMcpUrl: httpsBase ? `${httpsBase}/mcp` : directBase ? `${directBase}/mcp` : ""
  };
}

export function normalizeAllowedPrincipals({ selfStatus = null, allowedUsers = [], allowedTags = [] } = {}) {
  const users = new Set(
    (allowedUsers || [])
      .map((u) => String(u || "").trim().toLowerCase())
      .filter((u) => u && u !== "tagged-devices")
  );
  const tags = new Set(
    (allowedTags || [])
      .map((t) => {
        const cleaned = String(t || "").trim().toLowerCase();
        if (!cleaned) return "";
        return cleaned.startsWith("tag:") ? cleaned : `tag:${cleaned}`;
      })
      .filter(Boolean)
  );

  // Default strictly to the local Tailscale owner login when no explicit allowlist is supplied.
  if (users.size === 0 && tags.size === 0) {
    const selfLogin = String(selfStatus?.self?.loginName || "").trim().toLowerCase();
    if (selfLogin && !selfStatus?.self?.isTagged && selfLogin !== "tagged-devices") {
      users.add(selfLogin);
    }
  }

  return { users, tags };
}

function isAllowedHostHeader(hostHeader, allowedHosts = []) {
  if (!allowedHosts || allowedHosts.length === 0) return true;
  const normalized = String(hostHeader || "").trim().toLowerCase();
  if (!normalized) return false;
  return allowedHosts.some((h) => String(h || "").trim().toLowerCase() === normalized);
}

/**
 * Fail-closed zero-trust request authorizer for Tailscale ingress.
 * Supports:
 * - mode="serve": request arrives over loopback from local `tailscale serve` reverse proxy
 * - mode="direct": request arrives directly on Tailscale IPv4/IPv6 interface verified via `whois`
 */
export async function authorizeTailscaleRequest({
  mode = "serve",
  headers = {},
  remoteAddress = "",
  selfStatus = null,
  allowedUsers = [],
  allowedTags = [],
  sharedToken = "",
  allowedHosts = [],
  allowSameOrigin = false,
  whoisFn = null
} = {}) {
  const getHeader = (name) => {
    const lower = name.toLowerCase();
    if (typeof headers.get === "function") return headers.get(lower) || "";
    for (const [k, v] of Object.entries(headers || {})) {
      if (k.toLowerCase() === lower) return Array.isArray(v) ? v.join(", ") : String(v ?? "");
    }
    return "";
  };

  // 1. Strict Host header validation (anti-DNS-rebinding)
  const hostHeader = getHeader("host");
  if (!isAllowedHostHeader(hostHeader, allowedHosts)) {
    return { ok: false, status: 403, error: "Forbidden: invalid Host header" };
  }

  // 2. Reject browser Origin header on MCP endpoints (anti-CSRF)
  const originHeader = getHeader("origin");
  if (originHeader) {
    if (!allowSameOrigin) {
      return { ok: false, status: 403, error: "Forbidden: browser Origin header not allowed" };
    }
    let originHost = "";
    try {
      originHost = new URL(originHeader).host.toLowerCase();
    } catch {
      originHost = "";
    }
    if (!originHost || originHost !== hostHeader.trim().toLowerCase()) {
      return { ok: false, status: 403, error: "Forbidden: cross-origin request rejected" };
    }
  }

  // 3. Optional shared Bearer token (defense-in-depth / mandatory when no principal allowlist exists)
  const tokenConfigured = Boolean(String(sharedToken || "").trim());
  if (tokenConfigured) {
    const auth = getHeader("authorization");
    const prefix = "Bearer ";
    if (!auth.startsWith(prefix) || !constantTimeEqual(auth.slice(prefix.length), sharedToken)) {
      return { ok: false, status: 401, error: "Unauthorized: invalid Tailscale node bearer token" };
    }
  }

  const { users, tags } = normalizeAllowedPrincipals({ selfStatus, allowedUsers, allowedTags });
  if (users.size === 0 && tags.size === 0 && !tokenConfigured) {
    return {
      ok: false,
      status: 503,
      error: "Tailscale authorization not configured (self node is tagged or has no user login; pass --allow-ts-user, --allow-ts-tag, or --token)"
    };
  }

  const checkPrincipal = (loginName, peerTags = [], isTagged = false) => {
    const normalizedLogin = String(loginName || "").trim().toLowerCase();
    if (!isTagged && normalizedLogin && normalizedLogin !== "tagged-devices" && users.has(normalizedLogin)) {
      return { allowed: true, actor: normalizedLogin };
    }
    for (const t of peerTags || []) {
      const normalizedTag = String(t || "").trim().toLowerCase();
      if (tags.has(normalizedTag)) {
        return { allowed: true, actor: normalizedTag };
      }
    }
    // If operator configured ONLY a shared Bearer token with no user/tag allowlist on a tagged node,
    // allow authenticated Tailscale peers carrying the valid shared token.
    if (users.size === 0 && tags.size === 0 && tokenConfigured) {
      return { allowed: true, actor: normalizedLogin || peerTags?.[0] || "token-peer" };
    }
    return { allowed: false };
  };

  // 4. Direct Tailnet interface mode: verify peer IP cryptographically through tailscaled whois
  if (mode === "direct") {
    const peerIp = normalizeIpHost(remoteAddress);
    if (!isTailscaleIp(peerIp)) {
      return { ok: false, status: 403, error: "Forbidden: source IP is outside Tailscale CGNAT/ULA range" };
    }
    if (typeof whoisFn !== "function") {
      return { ok: false, status: 503, error: "Tailscale WhoIs verifier unavailable" };
    }
    const whois = await whoisFn(peerIp);
    if (!whois?.ok) {
      return { ok: false, status: 403, error: `Tailscale WhoIs verification failed: ${whois?.error || "unknown"}` };
    }
    const verdict = checkPrincipal(whois.loginName, whois.tags, whois.isTagged);
    if (!verdict.allowed) {
      return {
        ok: false,
        status: 403,
        error: `Forbidden: Tailscale peer (${whois.loginName || whois.tags.join(",") || peerIp}) is not in the allowlist`
      };
    }
    return {
      ok: true,
      verified: true,
      transport: "tailscale-direct",
      actor: verdict.actor,
      peer: { ...whois, ip: peerIp }
    };
  }

  // 5. Tailscale Serve mode: must arrive from local tailscaled over loopback
  if (mode === "serve") {
    if (!isLoopbackIp(remoteAddress)) {
      return { ok: false, status: 403, error: "Forbidden: Tailscale Serve backend accepts loopback proxy traffic only" };
    }
    const headerLogin = getHeader("tailscale-user-login").trim().toLowerCase();
    const forwardedIp = extractForwardedPeerIp(getHeader("x-forwarded-for"));

    if (forwardedIp) {
      if (!isTailscaleIp(forwardedIp)) {
        return { ok: false, status: 403, error: "Forbidden: X-Forwarded-For is not a Tailscale IP" };
      }
      if (typeof whoisFn === "function") {
        const whois = await whoisFn(forwardedIp);
        if (!whois?.ok) {
          return { ok: false, status: 403, error: `Tailscale WhoIs check failed: ${whois?.error || "unknown"}` };
        }
        if (headerLogin && !whois.isTagged && whois.loginName && headerLogin !== whois.loginName) {
          return { ok: false, status: 403, error: "Forbidden: Tailscale-User-Login mismatch with peer WhoIs" };
        }
        const verdict = checkPrincipal(whois.loginName || headerLogin, whois.tags, whois.isTagged);
        if (!verdict.allowed) {
          return {
            ok: false,
            status: 403,
            error: `Forbidden: Tailscale peer (${whois.loginName || whois.tags.join(",") || forwardedIp}) is not authorized`
          };
        }
        return {
          ok: true,
          verified: true,
          transport: "tailscale-serve",
          actor: verdict.actor,
          peer: { ...whois, ip: forwardedIp }
        };
      }
    }

    if (!headerLogin) {
      return { ok: false, status: 403, error: "Forbidden: missing Tailscale-User-Login header" };
    }
    const verdict = checkPrincipal(headerLogin, [], headerLogin === "tagged-devices");
    if (!verdict.allowed) {
      return { ok: false, status: 403, error: `Forbidden: Tailscale user "${headerLogin}" is not authorized` };
    }
    return {
      ok: true,
      verified: true,
      transport: "tailscale-serve",
      actor: verdict.actor,
      peer: { loginName: headerLogin, ip: forwardedIp || "" }
    };
  }

  return { ok: false, status: 403, error: `Unsupported Tailscale auth mode "${mode}"` };
}

/**
 * Runs `tailscale serve` in foreground mode as a managed child process so that
 * stopping the CLI tears down only this temporary serve listener without touching
 * any unrelated persistent `tailscale serve --bg` rules.
 */
export function spawnTailscaleServe({
  bin = "tailscale",
  localPort,
  httpsPort = DEFAULT_TAILSCALE_HTTPS_PORT,
  mountPath = "",
  spawnFn = spawn,
  onLog = () => {},
  onExit = () => {}
} = {}) {
  const args = ["serve", `--https=${httpsPort}`];
  if (mountPath) args.push(`--set-path=${mountPath}`);
  args.push(`http://127.0.0.1:${localPort}`);

  const child = spawnFn(bin, args, {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true
  });

  child.stdout?.on("data", (chunk) => {
    const line = String(chunk).trim();
    if (line) onLog("info", "[tailscale serve] " + line.slice(0, 240));
  });
  child.stderr?.on("data", (chunk) => {
    const line = String(chunk).trim();
    if (line) onLog("warn", "[tailscale serve] " + line.slice(0, 240));
  });
  child.on("exit", (code, signal) => {
    onExit(code, signal);
  });

  const stop = () => {
    try {
      if (child.exitCode === null && !child.killed) {
        child.kill("SIGTERM");
      }
    } catch {}
  };

  return { child, args, stop };
}
