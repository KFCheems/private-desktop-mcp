import { spawnSync } from "node:child_process";
import { getProxyForUrl } from "proxy-from-env";

export function normalizeIpHost(rawHost) {
  let host = String(rawHost || "").trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (host.startsWith("::ffff:")) host = host.slice(7);
  return host;
}

export function isTailscaleIp(rawHost) {
  const host = normalizeIpHost(rawHost);
  if (!host) return false;
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [a, b, c, d] = m.slice(1).map(Number);
    return a <= 255 && b <= 255 && c <= 255 && d <= 255 && a === 100 && b >= 64 && b <= 127;
  }
  return host.startsWith("fd7a:115c:a1e0:") && /^[0-9a-f:]+$/.test(host);
}

export function isTailscaleTarget(urlOrHost) {
  const raw = String(urlOrHost || "").trim();
  if (!raw) return false;
  let host = raw;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    try { host = new URL(raw).hostname; } catch { return false; }
  }
  const normalized = normalizeIpHost(host).replace(/\.$/, "");
  return Boolean(normalized) && (normalized === "ts.net" || normalized.endsWith(".ts.net") || isTailscaleIp(normalized));
}

const proxyEnvironmentKeys = ["https_proxy", "http_proxy", "all_proxy", "npm_config_https_proxy", "npm_config_http_proxy", "npm_config_proxy"];

export function hasEnvironmentProxy(env = process.env) {
  return Object.keys(env).some((k) => proxyEnvironmentKeys.includes(k.toLowerCase()) && String(env[k] ?? "").trim().length > 0);
}

export function normalizeProxy(value, source) {
  const raw = String(value || "").trim();
  if (!raw) return { mode: "direct", source };
  let parsed;
  try { parsed = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : "http://" + raw); }
  catch { return { mode: "unsupported", source, reason: "Invalid proxy address" }; }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    return { mode: "unsupported", source, reason: `Proxy protocol ${parsed.protocol} is not HTTP CONNECT; use an HTTP/Mixed proxy port` };
  }
  if (!parsed.hostname) return { mode: "unsupported", source, reason: "Missing proxy hostname" };
  return {
    mode: "proxy", source, url: parsed.href,
    description: `${parsed.protocol.slice(0, -1).toUpperCase()} CONNECT via ${parsed.hostname}:${parsed.port || (parsed.protocol === "https:" ? "443" : "80")}`
  };
}

export function queryWindowsProxy(url, { spawn = spawnSync } = {}) {
  const target = String(url).replace(/'/g, "''");
  const script = `$ErrorActionPreference='Stop';$u=[Uri]'${target}';$p=[System.Net.WebRequest]::GetSystemWebProxy();if($p.IsBypassed($u)){[Console]::Out.Write('DIRECT')}else{$v=$p.GetProxy($u);if($v.AbsoluteUri -eq $u.AbsoluteUri){[Console]::Out.Write('DIRECT')}else{[Console]::Out.Write($v.AbsoluteUri)}}`;
  const r = spawn("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], { encoding: "utf8", timeout: 6000, windowsHide: true, maxBuffer: 4096 });
  if (r.error || r.status !== 0) return { mode: "unavailable", source: "windows", reason: r.error?.code === "ETIMEDOUT" ? "Windows proxy lookup timed out" : "Windows proxy lookup failed" };
  const out = String(r.stdout || "").trim();
  if (out === "DIRECT") return { mode: "direct", source: "windows" };
  return out ? normalizeProxy(out, "windows") : { mode: "unavailable", source: "windows", reason: "Windows proxy lookup returned no result" };
}

function hostMatchesException(hostname, pattern) {
  const host = String(hostname || "").toLowerCase(), pat = String(pattern || "").trim().toLowerCase();
  if (!host || !pat) return false;
  if (pat === "*") return true;
  if (pat.startsWith("*.")) return host.endsWith(pat.slice(1)) && host.length > pat.length - 1;
  if (pat.startsWith(".")) return host === pat.slice(1) || host.endsWith(pat);
  return host === pat;
}

export function parseMacOsScutilProxy(output, url) {
  const text = String(output || "");
  if (!text.trim()) return { mode: "direct", source: "macos" };
  const fields = new Map(), exceptions = [];
  let inEx = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (/^ExceptionsList\s*:\s*<array>/.test(line)) { inEx = true; continue; }
    if (inEx) {
      if (line === "}") { inEx = false; continue; }
      const m = line.match(/^\d+\s*:\s*(.+)$/);
      if (m) exceptions.push(m[1].trim());
      continue;
    }
    const kv = line.match(/^([A-Za-z0-9_]+)\s*:\s*(.+)$/);
    if (kv) fields.set(kv[1], kv[2].trim());
  }
  let parsed = null;
  try { parsed = new URL(url); } catch {}
  if (parsed && exceptions.some((pat) => hostMatchesException(parsed.hostname, pat))) return { mode: "direct", source: "macos" };
  const wantHttps = parsed ? ["https:", "wss:"].includes(parsed.protocol) : true;
  if (wantHttps && fields.get("HTTPSEnable") === "1" && fields.get("HTTPSProxy")) {
    return normalizeProxy(`http://${fields.get("HTTPSProxy")}${fields.get("HTTPSPort") ? ":" + fields.get("HTTPSPort") : ""}`, "macos");
  }
  if (fields.get("HTTPEnable") === "1" && fields.get("HTTPProxy")) {
    return normalizeProxy(`http://${fields.get("HTTPProxy")}${fields.get("HTTPPort") ? ":" + fields.get("HTTPPort") : ""}`, "macos");
  }
  if (fields.get("SOCKSEnable") === "1" && fields.get("SOCKSProxy")) {
    return normalizeProxy(`socks5://${fields.get("SOCKSProxy")}${fields.get("SOCKSPort") ? ":" + fields.get("SOCKSPort") : ""}`, "macos");
  }
  return { mode: "direct", source: "macos" };
}

export function queryMacOsProxy(url, { spawn = spawnSync } = {}) {
  const r = spawn("scutil", ["--proxy"], { encoding: "utf8", timeout: 4000, maxBuffer: 16384 });
  if (r.error || r.status !== 0) return { mode: "unavailable", source: "macos", reason: r.error?.code === "ETIMEDOUT" ? "macOS proxy lookup timed out" : "macOS proxy lookup failed" };
  return parseMacOsScutilProxy(r.stdout, url);
}

export function resolveProxyForUrl(url, { platform = process.platform, env = process.env, envLookup = getProxyForUrl, windowsLookup = queryWindowsProxy, macosLookup = queryMacOsProxy } = {}) {
  if (isTailscaleTarget(url)) return { mode: "direct", source: "tailscale-bypass" };
  if (hasEnvironmentProxy(env)) {
    const chosen = envLookup(url);
    return chosen ? normalizeProxy(chosen, "environment") : { mode: "direct", source: "environment-bypass" };
  }
  if (platform === "win32") return windowsLookup(url);
  if (platform === "darwin") return macosLookup(url);
  return { mode: "direct", source: "system" };
}
