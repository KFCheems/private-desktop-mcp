import http from "node:http";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { HUB_PROTOCOL_VERSION, DEFAULT_HUB_VERSION, sanitizeLabel, sanitizeShort } from "../core/mcp-hub.mjs";
import { logLine } from "./logging.mjs";
import {
  DEFAULT_TAILSCALE_HTTPS_PORT, DEFAULT_TAILSCALE_DIRECT_PORT, authorizeTailscaleRequest,
  buildAllowedTailscaleHosts, buildTailscaleNodeUrls, createWhoIsResolver, spawnTailscaleServe, startServeWithCheck
} from "./tailscale.mjs";

const DEFAULT_MAX_REQUEST_BYTES = 16 * 1024 * 1024;
const DEFAULT_REQUEST_TIMEOUT_MS = 300000;
const DEFAULT_MAX_RESPONSE_BYTES = 32 * 1024 * 1024;

export function parseRequestPathname(rawUrl) {
  try { return new URL(rawUrl || "/", "http://localhost").pathname; } catch { return null; }
}

export function readIncomingBody(req, maxBytes = DEFAULT_MAX_REQUEST_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0, settled = false;
    const fail = (err) => { if (!settled) { settled = true; reject(err); } };
    req.on("data", (chunk) => {
      if (settled) return;
      if ((total += chunk.length) > maxBytes) { const e = new Error(`Request body exceeds limit (${maxBytes} bytes)`); e.statusCode = 413; req.destroy(); fail(e); return; }
      chunks.push(chunk);
    });
    req.on("end", () => { if (!settled) { settled = true; resolve(Buffer.concat(chunks).toString("utf8")); } });
    req.on("error", fail);
    req.on("aborted", () => { const e = new Error("Client aborted request"); e.statusCode = 499; fail(e); });
    req.on("close", () => { if (!settled && !req.complete) { const e = new Error("Client closed connection prematurely"); e.statusCode = 499; fail(e); } });
  });
}

export function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.writableEnded) return;
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...extraHeaders });
  res.end(JSON.stringify(payload));
}

export async function serveMcpEndpoint(req, res, { method, maxRequestBytes, handler }) {
  if (method !== "POST" && method !== "DELETE") {
    res.writeHead(405, { allow: "POST, DELETE", "cache-control": "no-store" });
    res.end(method === "GET" ? "POST/DELETE only" : "Method not allowed");
    return;
  }
  const body = method === "DELETE" ? "" : await readIncomingBody(req, maxRequestBytes);
  const ac = new AbortController();
  const onClose = () => { if (!res.writableEnded) { try { ac.abort(new Error("Client aborted")); } catch {} } };
  res.on("close", onClose);
  try {
    const out = await handler({ body, signal: ac.signal });
    if (!out?.streamed && !res.writableEnded) {
      const outHeaders = { "cache-control": "no-store" };
      for (const [k, v] of Object.entries(out.headers || {})) if (v !== undefined) outHeaders[k] = v;
      const status = out.status || 502;
      res.writeHead(status, outHeaders);
      if (out.bodyStream) {
        const reader = out.bodyStream.getReader();
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done || res.writableEnded) break;
            res.write(value);
          }
        } finally {
          try { reader.releaseLock(); } catch {}
          if (!res.writableEnded) res.end();
        }
      } else if (status === 202 || status === 204) {
        res.end();
      } else {
        res.end(out.body || "");
      }
    }
  } finally {
    res.off("close", onClose);
  }
}

export async function startTailscaleNodeServer({
  tsStatus, localBridge, deviceName = "Desktop", nodeId = "", cliVersion = DEFAULT_HUB_VERSION,
  policyMode = "FULL", machineContext = null, e2eePublicKey = "", isGatewayHealthy = () => true,
  preferDirect = false, httpsPort = DEFAULT_TAILSCALE_HTTPS_PORT, directPort = DEFAULT_TAILSCALE_DIRECT_PORT,
  proxyBindPort = 0, bindHostOverride = "", allowedUsers = [], allowedTags = [], sharedToken = "",
  maxRequestBytes = DEFAULT_MAX_REQUEST_BYTES, maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS, fileTransferRegistry = null, whoisFn = null, spawnServeFn = spawnTailscaleServe,
  skipServeSpawn = false, log = logLine
} = {}) {
  if (!tsStatus?.running || !tsStatus?.self) throw new Error(`Tailscale is not running (state=${tsStatus?.backendState || "unknown"}${tsStatus?.error ? ": " + tsStatus.error : ""}). Run \`tailscale up\` first.`);
  if (!localBridge?.forwardRequest) throw new Error("startTailscaleNodeServer requires localBridge");

  const urls = buildTailscaleNodeUrls(tsStatus, { httpsPort, directPort });
  const mode = !preferDirect && urls.httpsEnabled ? "serve" : "direct";
  const bindHost = bindHostOverride || (mode === "serve" ? "127.0.0.1" : tsStatus.self.ipv4);
  const listenPort = mode === "serve" ? proxyBindPort : directPort;
  if (!bindHost) throw new Error("Tailscale node has no bindable IPv4 address.");

  const resolvedWhois = whoisFn || createWhoIsResolver({ bin: tsStatus.bin || "tailscale" });
  const startedAt = Date.now();
  const safeName = sanitizeLabel(deviceName || tsStatus.self.hostName, "Desktop", 40);
  const stableNodeId = nodeId || `ts:${tsStatus.self.id || tsStatus.self.dnsName || tsStatus.self.ipv4}`;
  let allowedHosts = [], endpointBase = "", serveHandle = null;

  const server = http.createServer(async (req, res) => {
    const pathname = parseRequestPathname(req.url);
    if (!pathname) { sendJson(res, 400, { error: "Malformed request URL" }); return; }
    const method = req.method || "GET";
    try {
      const auth = await authorizeTailscaleRequest({
        mode, headers: req.headers, remoteAddress: req.socket?.remoteAddress || "",
        selfStatus: tsStatus, allowedUsers, allowedTags, sharedToken, allowedHosts, whoisFn: resolvedWhois
      });
      if (!auth.ok) { sendJson(res, auth.status || 403, { error: auth.error }); return; }
      if (pathname === "/healthz" && method === "GET") {
        sendJson(res, 200, { ok: true, gatewayReady: Boolean(isGatewayHealthy()), mode: policyMode, transport: auth.transport, actor: auth.actor });
        return;
      }
      if (pathname === "/pcc/node-info" && method === "GET") {
        sendJson(res, 200, {
          ok: true, kind: "private-desktop-mcp-node", protocol: HUB_PROTOCOL_VERSION,
          nodeId: stableNodeId, name: safeName, platform: sanitizeShort(process.platform, 24),
          arch: sanitizeShort(process.arch, 16), cliVersion: sanitizeShort(cliVersion, 24),
          mode: sanitizeShort(policyMode, 24), gatewayReady: Boolean(isGatewayHealthy()),
          uptimeMs: Date.now() - startedAt, ...(machineContext ? { context: machineContext } : {}),
          ...(e2eePublicKey ? { e2eePublicKey } : {}),
          tailscale: { mode, dnsName: tsStatus.self.dnsName || "", hostName: tsStatus.self.hostName || "", ipv4: tsStatus.self.ipv4 || "", endpointUrl: endpointBase ? `${endpointBase}/mcp` : "" }
        });
        return;
      }
      if (pathname.startsWith("/pcc/files/") && fileTransferRegistry) {
        const token = pathname.slice("/pcc/files/".length).trim();
        if (!/^(dl|ul)_[a-f0-9]{32}$/.test(token)) { sendJson(res, 404, { error: "Invalid transfer token" }); return; }
        if (method === "GET") {
          const rec = fileTransferRegistry.get(token);
          if (!rec || rec.kind !== "download") { sendJson(res, 404, { error: "Transfer token expired or not found" }); return; }
          res.writeHead(200, {
            "content-type": "application/octet-stream",
            "content-length": String(rec.size),
            "content-disposition": `attachment; filename="${String(rec.filename || "file").replace(/[^a-zA-Z0-9._-]/g, "_")}"`,
            "x-pcc-sha256": rec.sha256,
            "cache-control": "no-store"
          });
          fs.createReadStream(rec.path).on("error", () => { if (!res.writableEnded) res.end(); }).pipe(res);
          return;
        }
        if (method === "PUT") {
          const rec = fileTransferRegistry.consume(token);
          if (!rec || rec.kind !== "upload") { sendJson(res, 404, { error: "Upload token expired or not found" }); return; }
          await fsp.mkdir(path.dirname(rec.path), { recursive: true });
          const tmpPath = `${rec.path}.pcc-upload-${process.pid}-${Date.now()}`;
          const hash = crypto.createHash("sha256");
          let received = 0;
          try {
            await new Promise((resolve, reject) => {
              const ws = fs.createWriteStream(tmpPath);
              let done = false;
              const fail = (err) => { if (done) return; done = true; ws.destroy(); reject(err); };
              req.on("data", (chunk) => {
                received += chunk.length;
                if (received > rec.maxBytes) { const e = new Error(`Upload exceeds limit (${rec.maxBytes} bytes)`); e.statusCode = 413; req.destroy(); fail(e); return; }
                hash.update(chunk);
              });
              req.on("error", fail);
              ws.on("error", fail);
              ws.on("finish", () => { if (!done) { done = true; resolve(); } });
              req.pipe(ws);
            });
            await fsp.rename(tmpPath, rec.path);
            sendJson(res, 200, { ok: true, path: rec.path, size: received, sha256: hash.digest("hex") });
          } catch (err) {
            try { fs.rmSync(tmpPath, { force: true }); } catch {}
            sendJson(res, err?.statusCode || 500, { error: String(err?.message || err).slice(0, 180) });
          }
          return;
        }
        sendJson(res, 405, { error: "GET or PUT required" });
        return;
      }
      if (pathname === "/mcp") {
        await serveMcpEndpoint(req, res, {
          method, maxRequestBytes,
          handler: async ({ body, signal }) => {
            const r = await localBridge.forwardRequest({
              id: crypto.randomUUID(), method, headers: req.headers, body, signal,
              timeoutMs: requestTimeoutMs, maxBytes: maxResponseBytes, sourceLabel: `ts:${auth.actor}`,
              onStreamStart: ({ status, headers }) => {
                if (!res.headersSent && !res.writableEnded) res.writeHead(status || 200, { "cache-control": "no-store", ...(headers || {}) });
              },
              onStreamChunk: (chunk) => { if (!res.writableEnded) res.write(chunk); },
              onStreamEnd: () => { if (!res.writableEnded) res.end(); }
            });
            if (r.streamed) return { streamed: true };
            const headers = {};
            for (const k of ["content-type", "mcp-session-id", "mcp-protocol-version", "x-pcc-e2ee"]) if (r.headers?.[k]) headers[k] = r.headers[k];
            return { status: r.status || 502, headers, body: r.body || "", ...(r.bodyStream ? { bodyStream: r.bodyStream } : {}) };
          }
        });
        return;
      }
      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, err?.statusCode || 500, { error: String(err?.message || err).slice(0, 180) });
    }
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(listenPort, bindHost, () => { server.off("error", reject); resolve(); });
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : listenPort;
  allowedHosts = buildAllowedTailscaleHosts({ mode, bindHost, actualPort, httpsPort, self: tsStatus.self });
  endpointBase = mode === "serve" ? urls.httpsBase || `http://127.0.0.1:${actualPort}` : `http://${bindHost}:${actualPort}`;
  if (mode === "serve" && !skipServeSpawn) {
    serveHandle = await startServeWithCheck({ bin: tsStatus.bin || "tailscale", localPort: actualPort, httpsPort, spawnServeFn, onLog: log, onServerClose: () => new Promise((r) => server.close(() => r())) });
  }

  return {
    server, mode, bindHost, localPort: actualPort, httpsPort: mode === "serve" ? httpsPort : null,
    nodeId: stableNodeId, name: safeName, endpointBase, endpointUrl: `${endpointBase}/mcp`,
    close: async () => { try { serveHandle?.stop(); } catch {} await new Promise((r) => { try { server.close(() => r()); } catch { r(); } }); }
  };
}
